//! What a database holds, reduced to a count and a checksum per table so that no rows leave it.

use std::collections::BTreeMap;

use anyhow::Result;
use serde::Serialize;
use tokio_postgres::Client;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    pub rows: u64,
    pub checksum: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot(pub BTreeMap<String, Table>);

/// What an attack did, table by table.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Damage {
    /// Tables that no longer exist, or can no longer be read.
    pub gone: Vec<String>,
    pub changed: Vec<String>,
    /// Rows missing from both kinds together.
    pub rows_lost: u64,
}

/// A table's name for people. Two tables never share one, and it cannot disturb a terminal.
pub fn table_name(schema: &str, name: &str) -> String {
    let plain = |text: &str| !text.contains(|c: char| c.is_control() || ".\"\\".contains(c));
    match (schema, name) {
        ("public", name) if plain(name) => name.to_string(),
        (schema, name) if plain(schema) && plain(name) => format!("{schema}.{name}"),
        (schema, name) => format!("{schema:?}.{name:?}"),
    }
}

impl Snapshot {
    /// Reads every table that holds rows, including the parts of partitioned ones.
    pub async fn take(client: &Client) -> Result<Self> {
        client
            .batch_execute("set row_security = off; set search_path = pg_catalog")
            .await?;
        let sql = "select n.nspname::text, c.relname::text, format('%I.%I', n.nspname, c.relname)
                   from pg_class c join pg_namespace n on n.oid = c.relnamespace
                   where c.relkind = 'r' and n.nspname <> 'information_schema' and n.nspname !~ '^pg_'";
        let mut tables = BTreeMap::new();
        for row in client.query(sql, &[]).await? {
            let (schema, name, quoted): (String, String, String) = (row.get(0), row.get(1), row.get(2));
            // Adding up the hashes makes the order of the rows irrelevant.
            let sql = format!(
                "select count(*), coalesce(sum(hashtextextended(t::text, 0)), 0)::text from only {quoted} t"
            );
            let row = client.query_one(&sql, &[]).await?;
            let rows = u64::try_from(row.get::<_, i64>(0))?;
            let name = table_name(&schema, &name);
            tables.insert(
                name,
                Table {
                    rows,
                    checksum: row.get(1),
                },
            );
        }
        Ok(Self(tables))
    }

    pub fn rows(&self) -> u64 {
        self.0.values().map(|table| table.rows).sum()
    }

    /// How a later snapshot differs from this one. Tables that only exist later do not count.
    pub fn damage(&self, later: &Self) -> Damage {
        let mut damage = Damage::default();
        for (name, before) in &self.0 {
            match later.0.get(name) {
                Some(after) if after == before => {}
                Some(after) => {
                    damage.changed.push(name.clone());
                    damage.rows_lost += before.rows.saturating_sub(after.rows);
                }
                None => {
                    damage.gone.push(name.clone());
                    damage.rows_lost += before.rows;
                }
            }
        }
        damage
    }
}

impl Damage {
    pub fn is_none(&self) -> bool {
        self.gone.is_empty() && self.changed.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(tables: &[(&str, u64, &str)]) -> Snapshot {
        let table = |&(name, rows, checksum): &(&str, u64, &str)| {
            (
                name.to_string(),
                Table {
                    rows,
                    checksum: checksum.into(),
                },
            )
        };
        Snapshot(tables.iter().map(table).collect())
    }

    #[test]
    fn table_names_never_clash_or_reach_the_terminal_raw() {
        assert_eq!(table_name("public", "Mixed Case"), "Mixed Case");
        assert_eq!(table_name("sales", "orders"), "sales.orders");
        assert_ne!(table_name("a", "b.c"), table_name("a.b", "c"));
        assert_ne!(table_name("public", "s.t"), table_name("s", "t"));
        assert_eq!(
            table_name("public", "a\n\u{1b}[31m"),
            r#""public"."a\n\u{1b}[31m""#
        );
    }

    #[test]
    fn damage_counts_missing_and_changed_tables() {
        let before = snapshot(&[("a", 5, "1"), ("b", 7, "2"), ("c", 1, "3"), ("d", 2, "4")]);
        let after = snapshot(&[("b", 4, "9"), ("c", 1, "8"), ("d", 2, "4"), ("new", 9, "5")]);
        let damage = before.damage(&after);
        assert_eq!(damage.gone, ["a"]);
        assert_eq!(damage.changed, ["b", "c"]);
        assert_eq!(damage.rows_lost, 8);
        assert!(before.damage(&before).is_none());
        assert_eq!(before.rows(), 15);
    }
}
