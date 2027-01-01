//! Writes the SQL that takes the dangerous powers away from a login.

use anyhow::Result;
use tokio_postgres::Client;

/// Lines of SQL in the order they must run. Names are quoted by Postgres itself.
const LINES: &str = "
with login as (select oid, rolname, rolsuper from pg_roles where rolname = $1),
tables as (
    select c.oid, c.relowner, format('%I.%I', n.nspname, c.relname) as name
    from pg_class c join pg_namespace n on n.oid = c.relnamespace
    where c.relkind in ('r', 'p') and n.nspname <> 'information_schema' and n.nspname !~ '^pg_'
),
owned as (select t.* from tables t, login l where t.relowner = l.oid),
-- Roles that let the login act as a table's owner, or that carry dangerous powers of their own.
groups as (
    select r.rolname from pg_auth_members m join pg_roles r on r.oid = m.roleid, login l
    where m.member = l.oid and (
        r.rolsuper
        or exists (select from tables t where pg_has_role(r.oid, t.relowner, 'member'))
        or r.rolname in ('pg_write_all_data', 'pg_execute_server_program', 'pg_write_server_files'))
),
-- What the login could do before, minus deleting. Asked now, because later lines take it away.
kept as (
    select t.name, string_agg(p.power, ', ' order by p.place) as powers
    from tables t, login l,
         (values (1, 'select'), (2, 'insert'), (3, 'update')) p (place, power)
    where has_table_privilege(l.oid, t.oid, p.power) group by t.name
)
select line from (
    select 1 as step, format('alter role %I nosuperuser nocreaterole nobypassrls;', rolname) as line
    from login
    union all select 2, format('create role %I nologin;', left(rolname, 50) || '_tables') from login
    where exists (select from owned)
    union all select 3, format('alter table %s owner to %I;', o.name, left(l.rolname, 50) || '_tables')
    from owned o, login l
    union all select 4, format('revoke %I from %I;', g.rolname, l.rolname) from groups g, login l
    union all select 5, format('revoke delete, truncate on %s from %I;', t.name, l.rolname)
    from tables t, login l where has_table_privilege(l.oid, t.oid, 'delete')
    union all select 6, format('grant %s on %s to %I;', k.powers, k.name, l.rolname) from kept k, login l
    union all select 7, format('grant usage on schema %I to %I;', n.nspname, l.rolname)
    from pg_namespace n, login l
    where n.nspname <> 'information_schema' and n.nspname !~ '^pg_'
      and has_schema_privilege(l.oid, n.oid, 'usage')
    union all select 8, format('grant usage on sequence %I.%I to %I;', n.nspname, c.relname, l.rolname)
    from pg_class c join pg_namespace n on n.oid = c.relnamespace, login l
    where c.relkind = 'S' and n.nspname !~ '^pg_' and has_sequence_privilege(l.oid, c.oid, 'usage')
) lines order by step, line";

/// The whole file, ready to read and to run.
pub async fn write(operator: &Client, login: &str) -> Result<String> {
    let rows = operator.query(LINES, &[&login]).await?;
    let mut sql = String::from(
        "-- Written by Mutiny. Read it before you run it, and try it somewhere safe first.\n\
         -- The login keeps reading, adding and changing rows. It can no longer delete rows or drop tables.\n\
         -- If your app deletes rows somewhere, take that table's \"revoke delete\" line out.\n\n\
         begin;\n",
    );
    for row in rows {
        sql += row.try_get(0)?;
        sql.push('\n');
    }
    sql += "commit;\n";
    Ok(sql)
}

/// How many tables hold rows that the login can still overwrite.
pub async fn overwritable(operator: &Client, login: &str) -> Result<usize> {
    // Updating a table also reaches its partitions, whatever the rights on those are.
    let sql = "with recursive reached (oid) as (
                   select c.oid from pg_class c join pg_namespace n on n.oid = c.relnamespace
                   where c.relkind in ('r', 'p') and n.nspname <> 'information_schema' and n.nspname !~ '^pg_'
                     and has_schema_privilege($1, n.oid, 'usage')
                     and has_any_column_privilege($1, c.oid, 'update')
                   union select inhrelid from reached join pg_inherits on inhparent = reached.oid)
               select count(*) from reached join pg_class c using (oid) where c.relkind = 'r'";
    let tables: i64 = operator.query_one(sql, &[&login]).await?.try_get(0)?;
    Ok(usize::try_from(tables)?)
}
