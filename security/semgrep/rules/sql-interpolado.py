from psycopg import sql
from sqlalchemy import select, text


def positivos(cur, sesion, q, tabla):
    # ruleid: sql-interpolado
    cur.execute(f"SELECT id FROM users WHERE name = '{q}'")
    consulta = f"SELECT id FROM users WHERE name LIKE '%{q}%'"
    # ruleid: sql-interpolado
    cur.execute(consulta)
    # ruleid: sql-interpolado
    cur.execute("SELECT id FROM users WHERE name = '%s'" % q)
    # ruleid: sql-interpolado
    cur.execute("SELECT id FROM users WHERE name = '{}'".format(q))
    # ruleid: sql-interpolado
    cur.execute("SELECT id FROM " + tabla)
    # ruleid: sql-interpolado
    sesion.execute(text(f"SELECT id FROM users WHERE name = '{q}'"))
    # ruleid: sql-interpolado
    cur.executemany(f"INSERT INTO {tabla} VALUES (%s)", [(q,)])


def negativos(cur, sesion, User, q, tabla):
    # ok: sql-interpolado
    cur.execute("SELECT id FROM users WHERE name = %s", (q,))
    # ok: sql-interpolado
    cur.execute("SELECT id FROM users WHERE name LIKE %s", (f"%{q}%",))
    # ok: sql-interpolado
    cur.execute("SELECT id " + "FROM users")
    # ok: sql-interpolado
    sesion.execute(text("SELECT id FROM users WHERE name = :q"), {"q": q})
    # ok: sql-interpolado
    sesion.execute(select(User).where(User.name == q))
    # ok: sql-interpolado
    cur.execute(sql.SQL("SELECT id FROM {}").format(sql.Identifier(tabla)))
    # ok: sql-interpolado
    print(f"sin base de datos {q}")
