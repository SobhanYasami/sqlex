-- sqlex lab seed (PostgreSQL)
CREATE TABLE products (
  id INT PRIMARY KEY,
  name VARCHAR(64),
  category VARCHAR(32),
  price NUMERIC(8,2),
  released BOOLEAN
);
INSERT INTO products VALUES
 (1,'Gaming Mouse','peripherals',49.99,true),
 (2,'Mechanical Keyboard','peripherals',129.50,true),
 (3,'4K Monitor','displays',399.00,true),
 (4,'USB-C Hub','accessories',59.95,true),
 (5,'Unreleased Prototype','secret',0.00,false);

CREATE TABLE users (
  id SERIAL PRIMARY KEY,
  username VARCHAR(32) UNIQUE,
  password VARCHAR(64),
  email VARCHAR(64),
  role VARCHAR(16)
);
INSERT INTO users (username,password,email,role) VALUES
 ('administrator','pg_adm1n_k3y','admin@shop.local','admin'),
 ('wiener','peter','wiener@shop.local','user'),
 ('carlos','montoya','carlos@shop.local','user');

CREATE SCHEMA IF NOT EXISTS vault;
CREATE TABLE vault.api_keys (id INT PRIMARY KEY, owner VARCHAR(32), token VARCHAR(64));
INSERT INTO vault.api_keys VALUES (1,'administrator','pk_live_9f3a2b7c41de');
