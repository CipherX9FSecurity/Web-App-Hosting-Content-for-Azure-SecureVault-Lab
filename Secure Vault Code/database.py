import os
import pymssql
from keyvault import get_secret


def get_connection():
    # SQL password is NOT stored in app code or app settings - it is read from Key Vault.
    password = get_secret(os.environ.get("SQL_PASSWORD_SECRET_NAME", "SQLAdminPass"))
    return pymssql.connect(
        server=os.environ["SQL_SERVER"],          # sql-securevault-20.database.windows.net
        user=os.environ["SQL_USERNAME"],
        password=password,
        database=os.environ["SQL_DATABASE"],      # SQLDB-SecureVault
        port=1433,
        login_timeout=30,
        as_dict=True,
    )


def _run(sql, params=(), fetch=None, commit=False):
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(sql, params)
        result = None
        if fetch == "one":
            result = cur.fetchone()
        elif fetch == "all":
            result = cur.fetchall()
        if commit:
            conn.commit()
        return result
    finally:
        conn.close()


def create_user(email, password_hash, department):
    _run("INSERT INTO dbo.Users (Email, PasswordHash, Department) VALUES (%s, %s, %s)",
         (email, password_hash, department), commit=True)


def get_user_by_email(email):
    return _run("SELECT UserId, Email, PasswordHash, Department FROM dbo.Users WHERE Email = %s",
                (email,), fetch="one")


def add_note(user_id, title, enc):
    _run("""INSERT INTO dbo.SecureNotes (UserId, Title, EncryptedContent, Nonce, WrappedKey)
            VALUES (%s, %s, %s, %s, %s)""",
         (user_id, title, enc["encrypted_content"], enc["nonce"], enc["wrapped_key"]), commit=True)


def list_notes(user_id):
    return _run("""SELECT NoteId, Title, EncryptedContent, Nonce, WrappedKey, CreatedAt
                   FROM dbo.SecureNotes WHERE UserId = %s ORDER BY CreatedAt DESC""",
                (user_id,), fetch="all")


def ping():
    return _run("SELECT 1 AS ok", fetch="one")["ok"]
