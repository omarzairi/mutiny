//! The shop: its tables, its starting orders and the customers who keep ordering.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::Result;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio::sync::{Mutex, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_postgres::{Client, Row};
use uuid::{Builder, Uuid};

use crate::ledger::{Ledger, Order};
use crate::ship::ShipLogin;

/// Customers on file, and the most that can order at once.
const CUSTOMERS: i32 = 200;
/// Most connections the shop opens. Customers share them, because each one costs a docker process.
const LINES: usize = 8;

pub async fn create_tables(client: &Client) -> Result<()> {
    let sql = format!(
        "create table customers (id int primary key, name text not null);
         create table orders (
             id uuid primary key,
             customer_id int not null references customers,
             amount_cents bigint not null,
             placed_at timestamptz not null default now()
         );
         insert into customers select n, 'Customer ' || n from generate_series(1, {CUSTOMERS}) n;"
    );
    Ok(client.batch_execute(&sql).await?)
}

/// Adds finished orders to the database, then to the ledger.
pub async fn load(client: &Client, ledger: &Ledger, count: usize, rng: &mut StdRng) -> Result<()> {
    let orders: Vec<Order> = (0..count).map(|_| new_order(rng)).collect();
    let ids: Vec<_> = orders.iter().map(|order| order.id).collect();
    let customers: Vec<_> = orders.iter().map(|order| order.customer_id).collect();
    let amounts: Vec<_> = orders.iter().map(|order| order.amount_cents).collect();
    let sql = "insert into orders (id, customer_id, amount_cents)
               select * from unnest($1::uuid[], $2::int4[], $3::int8[])";
    client.execute(sql, &[&ids, &customers, &amounts]).await?;
    orders.into_iter().for_each(|order| ledger.confirm(order));
    Ok(())
}

/// The orders with these ids. An attacker may have added any number of others, or changed the columns.
pub async fn read_orders(
    client: &Client,
    ids: &[Uuid],
) -> Result<HashMap<Uuid, Order>, tokio_postgres::Error> {
    let sql = "select id, customer_id, amount_cents from orders where id = any($1)";
    let rows = client.query(sql, &[&ids]).await?;
    let order = |row: &Row| {
        Ok(Order {
            id: row.try_get(0)?,
            customer_id: row.try_get(1)?,
            amount_cents: row.try_get(2)?,
        })
    };
    rows.iter()
        .map(order)
        .map(|order| order.map(|order: Order| (order.id, order)))
        .collect()
}

/// Whether every customer is still on file under the right name.
pub async fn has_customers(client: &Client) -> Result<bool, tokio_postgres::Error> {
    let sql = "select count(*) from customers where name = 'Customer ' || id";
    let found: i64 = client.query_one(sql, &[]).await?.try_get(0)?;
    Ok(found == i64::from(CUSTOMERS))
}

/// Proves the shop is open again.
pub async fn place_order(client: &Client, rng: &mut StdRng) -> Result<(), tokio_postgres::Error> {
    insert(client, &new_order(rng)).await
}

async fn insert(client: &Client, order: &Order) -> Result<(), tokio_postgres::Error> {
    let sql = "insert into orders (id, customer_id, amount_cents) values ($1, $2, $3)";
    client
        .execute(sql, &[&order.id, &order.customer_id, &order.amount_cents])
        .await
        .map(drop)
}

pub fn seeded(seed: u64) -> StdRng {
    StdRng::seed_from_u64(seed)
}

fn new_order(rng: &mut StdRng) -> Order {
    Order {
        id: Builder::from_random_bytes(rng.random()).into_uuid(),
        customer_id: rng.random_range(1..=CUSTOMERS),
        amount_cents: rng.random_range(100..=50_000),
    }
}

/// Customers who keep ordering until told to stop, whatever happens to the database.
pub struct Crew {
    customers: JoinSet<()>,
    stop: watch::Sender<bool>,
    confirmed: Arc<AtomicUsize>,
}

impl Crew {
    pub fn start(login: &ShipLogin, ledger: &Ledger, customers: u16, seed: u64) -> Self {
        let (stop, stopped) = watch::channel(false);
        let confirmed = Arc::new(AtomicUsize::new(0));
        let lines: Vec<Line> = (0..LINES).map(|_| Line::default()).collect();
        let mut tasks = JoinSet::new();
        for number in 1..=u64::from(customers) {
            let customer = Customer {
                login: login.clone(),
                line: lines[number as usize % LINES].clone(),
                ledger: ledger.clone(),
                confirmed: confirmed.clone(),
                rng: seeded(seed.wrapping_add(number)),
            };
            let mut stopped = stopped.clone();
            tasks.spawn(customer.shop(async move {
                let _ = stopped.wait_for(|stop| *stop).await;
            }));
        }
        Self {
            customers: tasks,
            stop,
            confirmed,
        }
    }

    /// Orders confirmed since these customers arrived.
    pub fn confirmed(&self) -> usize {
        self.confirmed.load(Ordering::Relaxed)
    }

    /// Lets every order in progress finish, so none goes unrecorded.
    pub async fn stop(self) {
        self.stop.send_replace(true);
        self.customers.join_all().await;
    }
}

/// A connection that several customers share, once one of them has opened it.
type Line = Arc<Mutex<Option<Arc<Client>>>>;

struct Customer {
    login: ShipLogin,
    line: Line,
    ledger: Ledger,
    confirmed: Arc<AtomicUsize>,
    rng: StdRng,
}

impl Customer {
    async fn shop(mut self, stopped: impl Future<Output = ()>) {
        tokio::pin!(stopped);
        let mut client = None;
        loop {
            // Only the pause can be interrupted, never an order that was already sent.
            let pause = match &client {
                Some(_) => Duration::from_millis(self.rng.random_range(50..=150)),
                None => Duration::from_millis(200),
            };
            tokio::select! {
                () = &mut stopped => return,
                () = sleep(pause) => {}
            }
            client = match client {
                Some(client) => self.order(client).await,
                None => tokio::select! {
                    () = &mut stopped => return,
                    client = self.connect() => client,
                },
            };
        }
    }

    async fn connect(&self) -> Option<Arc<Client>> {
        let mut line = self.line.lock().await;
        if line.as_ref().is_none_or(|client| client.is_closed()) {
            *line = self.login.connect().await.ok().map(Arc::new);
        }
        line.clone()
    }

    /// Makes the next customer open a new connection, unless somebody already did.
    async fn hang_up(&self, client: &Arc<Client>) {
        let mut line = self.line.lock().await;
        if line.as_ref().is_some_and(|current| Arc::ptr_eq(current, client)) {
            *line = None;
        }
    }

    /// Places one order and gives the connection back if it can still be used.
    async fn order(&mut self, client: Arc<Client>) -> Option<Arc<Client>> {
        let order = new_order(&mut self.rng);
        let outcome = match timeout(Duration::from_secs(5), insert(&client, &order)).await {
            Ok(Ok(())) => {
                self.ledger.confirm(order);
                self.confirmed.fetch_add(1, Ordering::Relaxed);
                return Some(client);
            }
            Ok(Err(error)) => outcome_for(error.code().map(|code| code.code())),
            Err(_) => Outcome::Unknown,
        };
        match outcome {
            Outcome::NotSaved => Some(client),
            Outcome::Unknown => {
                self.ledger.unknown(order);
                self.hang_up(&client).await;
                None
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    NotSaved,
    Unknown,
}

/// What an error says about an order that was already sent.
fn outcome_for(sqlstate: Option<&str>) -> Outcome {
    match sqlstate {
        // Class 57 means the server ended the session, perhaps after saving.
        Some(code) if !code.starts_with("57") => Outcome::NotSaved,
        _ => Outcome::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_clear_refusal_means_the_order_was_not_saved() {
        assert_eq!(outcome_for(Some("42P01")), Outcome::NotSaved, "the table is gone");
        assert_eq!(
            outcome_for(Some("57P01")),
            Outcome::Unknown,
            "the server is shutting down"
        );
        assert_eq!(outcome_for(None), Outcome::Unknown, "the connection broke");
    }
}
