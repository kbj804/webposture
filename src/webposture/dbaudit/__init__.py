"""Local DBMS audit against the KISA guide's DBMS chapter (D-01 to D-26).

webposture connects to a database read-only and judges the KISA DBMS items from the
server's own catalogs and settings. PostgreSQL and MySQL are judged so far; the guide
also covers Oracle, MS-SQL, Altibase, Tibero and Cubrid, which need a real server or a
sample to verify and are not built yet. No password hash, connection string or other
secret value is ever read into the result.
"""
