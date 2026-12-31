//! The shop: its tables, its starting orders and the customers who keep ordering.

use anyhow::Result;
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use tokio_postgres::Client;
use uuid::Builder;

use crate::ledger::{Ledger, Order};

/// Customers on file, and the most that can order at once.
const CUSTOMERS: i32 = 200;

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
