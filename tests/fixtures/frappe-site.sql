-- A Frappe site with one customer, as production has it (the scheduler on), for
-- checks.dev-data-vm: the tables frappe-nix's sanitizer reads, and a DocType it has no rule for.
create table tabDocType (name varchar(140) primary key, owner varchar(140), issingle tinyint, istable tinyint, autoname varchar(140));
create table tabDocField (name varchar(140) primary key, parent varchar(140), parenttype varchar(140), fieldname varchar(140), fieldtype varchar(140), options text, fetch_from text);
create table `tabCustom Field` (name varchar(140) primary key, dt varchar(140), fieldname varchar(140), fieldtype varchar(140), options text, fetch_from text);
create table `tabProperty Setter` (name varchar(140) primary key, doc_type varchar(140), field_name varchar(140), property varchar(140), value text);
create table tabSingles (doctype varchar(140), field varchar(140), value longtext);
create table tabSeries (name varchar(100) primary key, current int);
create table tabDefaultValue (name varchar(140) primary key, parent varchar(140), parenttype varchar(140), defkey varchar(140), defvalue text);
create table tabFile (name varchar(140) primary key, owner varchar(140), modified_by varchar(140), is_folder tinyint);
create table tabUser (name varchar(140) primary key, email varchar(140), first_name varchar(140), last_name varchar(140), full_name varchar(140), username varchar(140), enabled tinyint);
create table `tabEmail Account` (name varchar(140) primary key, enable_outgoing tinyint, enable_incoming tinyint);
create table `tabInstalled Application` (name varchar(140) primary key, idx int, app_name varchar(140));
create table tabCustomer (name varchar(140) primary key, customer_name varchar(140), notes text);
create table __Auth (doctype varchar(140), name varchar(255), fieldname varchar(140), password text, encrypted tinyint, primary key (doctype, name, fieldname));
insert into tabDocType (name, issingle, istable, autoname) values
  ('DocType', 0, 0, ''), ('DocField', 0, 1, 'hash'), ('Custom Field', 0, 0, ''), ('Property Setter', 0, 0, ''), ('System Settings', 1, 0, ''),
  ('DefaultValue', 0, 1, 'hash'), ('File', 0, 0, 'hash'), ('User', 0, 0, ''), ('Email Account', 0, 0, ''),
  ('Installed Application', 0, 1, 'hash'), ('Customer', 0, 0, 'field:customer_name');
insert into tabDocField (name, parent, fieldname, fieldtype) values
  ('f1', 'Customer', 'customer_name', 'Data'), ('f2', 'Customer', 'notes', 'Text'), ('f3', 'System Settings', 'enable_scheduler', 'Check'),
  ('f4', 'Email Account', 'enable_outgoing', 'Check'), ('f5', 'Email Account', 'enable_incoming', 'Check');
insert into tabSingles values ('System Settings', 'enable_scheduler', '1');
insert into `tabEmail Account` values ('Sales', 1, 1);
insert into tabUser (name, email, enabled) values ('Administrator', 'admin@example.com', 1), ('ezekiel@canary.test', 'ezekiel@canary.test', 1);
insert into `tabInstalled Application` values ('a1', 1, 'frappe');
insert into tabCustomer values ('Ezekiel Canary', 'Ezekiel Canary', 'call Ezekiel Canary');
