CREATE TABLE users (
    username       TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL,
    salt           TEXT NOT NULL,
    role           TEXT NOT NULL,
    department     TEXT NOT NULL
);

CREATE TABLE devices (
    device_id       TEXT PRIMARY KEY,
    device_type     TEXT NOT NULL,
    owner_username  TEXT          -- nullable: h4 (Server) tidak punya pemilik manusia
);
