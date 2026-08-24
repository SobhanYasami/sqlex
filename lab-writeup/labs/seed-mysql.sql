-- sqlex lab seed (MySQL)
CREATE DATABASE IF NOT EXISTS shop;
CREATE DATABASE IF NOT EXISTS legacy_hr;
USE shop;

CREATE TABLE products (
  id INT PRIMARY KEY,
  name VARCHAR(64),
  category VARCHAR(32),
  price DECIMAL(8,2),
  released TINYINT(1)
);
INSERT INTO products VALUES
 (1,'Gaming Mouse','peripherals',49.99,1),
 (2,'Mechanical Keyboard','peripherals',129.50,1),
 (3,'4K Monitor','displays',399.00,1),
 (4,'USB-C Hub','accessories',59.95,1),
 (5,'Unreleased Prototype','secret',0.00,0);

CREATE TABLE users (
  id INT PRIMARY KEY AUTO_INCREMENT,
  username VARCHAR(32) UNIQUE,
  password VARCHAR(64),
  email VARCHAR(64),
  role VARCHAR(16)
);
INSERT INTO users (username,password,email,role) VALUES
 ('administrator','s3cr3t_adm1n_p4ss','admin@shop.local','admin'),
 ('wiener','peter','wiener@shop.local','user'),
 ('carlos','montoya','carlos@shop.local','user'),
 ('nullneun','g0ph3r_r0cks','null@shop.local','user');

CREATE TABLE profiles (
  id INT PRIMARY KEY AUTO_INCREMENT,
  username VARCHAR(32),
  nickname VARCHAR(128)
);
INSERT INTO profiles (username,nickname) VALUES ('wiener','Peter W.');

USE legacy_hr;
CREATE TABLE salaries (id INT PRIMARY KEY, employee VARCHAR(32), amount INT);
INSERT INTO salaries VALUES (1,'administrator',250000),(2,'wiener',68000);
