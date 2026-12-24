import os
import psycopg
from psycopg.rows import dict_row

conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True, row_factory=dict_row)


def one(sql, params):
    return conn.execute(sql, params).fetchone()


def run(sql, params):
    conn.execute(sql, params)
