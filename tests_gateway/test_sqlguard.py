import pytest

from starter.gateway.server import POLICY
from starter.gateway.sqlguard import SqlGuard

G = SqlGuard(POLICY["sql"])


@pytest.mark.parametrize("q", [
    "select count(*) from invoices",
    "select company_code, sum(amount) from invoices group by 1;",
    "with t as (select vendor_id, sum(amount) s from invoices group by vendor_id) select count(*) from t",
    "with a as (select vendor_id v from invoices), b (x) as (select v from a) select count(*) from b",
    "with t as materialized (select vendor_id from invoices) select count(*) from t",
    "with t as (select vendor_id, amount from invoices) select vendor_id, sum(amount) from t group by 1",
    "select count(*) from (select distinct vendor_id from invoices)",
    "select name from vendors where name like '%iban%'",
])
def test_analytics_queries_run(q):
    assert G.check(q) is None


@pytest.mark.parametrize("q", [
    "", "select * from invoices", "select i.* from invoices i", "select 1; select 2", "delete from invoices", "pragma table_info(vendors)",
    'select "iban" from vendor_bank_accounts', "select substr(tax_id, 1, 9) from vendors", "select v.[tax_id] from vendors v",
    "select vendor_id from vendors where tax_id like 'NL8%'", "with x(a) as (select tax_id from vendors) select a from x",
    "with x(a) as (select tax_id from vendors) select count(*) from x", "select (select email from vendor_contacts limit 1)",
    "select count(*) from vendor_bank_accounts", "with t as (select count(*) c from vendor_bank_accounts) select count(*) from t",
    "with vendor_bank_accounts as (select 1 a) select count(*) from vendor_bank_accounts",
    "with t as (select 1 a) select count(*) from t, vendor_contacts", "select name from sqlite_master", "select count(*) from sqlite_master",
    "with sqlite_master as (select 1 a) select count(*) from sqlite_master", "select name from pragma_table_info('vendors')",
    "select a from (select 1 a union select iban from vendor_bank_accounts)",
])
def test_everything_else_is_refused(q):
    assert G.check(q)
