-- Fixture: the down script path is a directory, so reading it fails with a non-ENOENT error.
CREATE TABLE IF NOT EXISTS fixture_thing (id INT NOT NULL, PRIMARY KEY (id));
