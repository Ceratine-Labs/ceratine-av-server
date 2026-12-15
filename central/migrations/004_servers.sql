-- What fetches the list is a VPN Center, and one VPN Center may look after many
-- customers (Ryan, 15 December 2026). It is called a server, everywhere, and
-- its key can be made new.
ALTER TABLE customers RENAME TO servers;
ALTER INDEX customers_name RENAME TO servers_name;
ALTER TABLE servers ADD COLUMN key_made_at timestamptz;
ALTER TABLE customer_days RENAME TO server_days;
ALTER TABLE server_days RENAME COLUMN customer TO server;
