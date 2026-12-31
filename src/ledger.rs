//! The customers' own record of their orders, kept outside the database.
//!
//! After a restore, this is the proof of what should be there.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Order {
    pub id: Uuid,
    pub customer_id: i32,
    pub amount_cents: i64,
}

/// When the order was confirmed, compared with the last good moment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Before,
    After,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Postgres acknowledged the order.
    Confirmed,
    /// The connection broke before an answer came, so the order may or may not exist.
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub order: Order,
    pub state: State,
    pub phase: Phase,
}

#[derive(Default)]
struct Book {
    entries: Vec<Entry>,
    marked: bool,
}

/// Shared between every customer. Clones write to the same book.
#[derive(Clone, Default)]
pub struct Ledger(Arc<Mutex<Book>>);

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn confirm(&self, order: Order) {
        self.write(order, State::Confirmed);
    }

    pub fn unknown(&self, order: Order) {
        self.write(order, State::Unknown);
    }

    /// Everything written from now on counts as after the attack.
    pub fn mark(&self) {
        self.book().marked = true;
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.book().entries.clone()
    }

    fn write(&self, order: Order, state: State) {
        let mut book = self.book();
        let phase = if book.marked {
            Phase::After
        } else {
            Phase::Before
        };
        book.entries.push(Entry {
            order,
            state,
            phase,
        });
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mark_separates_before_from_after() {
        let order = || Order {
            id: Uuid::new_v4(),
            customer_id: 1,
            amount_cents: 100,
        };
        let ledger = Ledger::new();
        ledger.confirm(order());
        ledger.clone().mark();
        ledger.confirm(order());
        ledger.unknown(order());
        let seen: Vec<_> = ledger
            .entries()
            .iter()
            .map(|e| (e.state, e.phase))
            .collect();
        assert_eq!(
            seen,
            [
                (State::Confirmed, Phase::Before),
                (State::Confirmed, Phase::After),
                (State::Unknown, Phase::After),
            ]
        );
    }
}
