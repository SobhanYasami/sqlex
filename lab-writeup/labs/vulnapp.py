#!/usr/bin/env python3
"""
sqlex lab target -- INTENTIONALLY VULNERABLE. Localhost only. Never expose.

Each route isolates one injection context/technique so a sqlex run proves
exactly one capability at a time.

  GET  /mysql/product?id=1              boolean-blind, MySQL, GET param
  GET  /mysql/error?id=1                error-based, MySQL (SQL error echoed)
  GET  /mysql/time?id=1                 time-blind, MySQL (errors+content suppressed)
  POST /mysql/search   (q=...)          boolean-blind, POST body
  GET  /mysql/prefs    (Cookie: pid=1)  boolean-blind, Cookie param
  GET  /mysql/track    (X-Client-Id)    boolean-blind, HTTP header
  POST /mysql/api/product (JSON)        boolean-blind, JSON body
  GET  /mysql/waf?id=1                  boolean-blind behind a naive WAF (tamper lab)
  POST /mysql/profile/set (nick=...)    second-order: stored here...
  GET  /mysql/profile                   ...evaluated here
  GET  /pg/product?id=1                 boolean-blind, PostgreSQL
  GET  /pg/error?id=1                   error-based, PostgreSQL
  GET  /pg/time?id=1                    time-blind, PostgreSQL
"""
import re, sys, json, os, urllib.parse
import pymysql, psycopg
from flask import Flask, request, Response, make_response

app = Flask(__name__)

# Optional request tracing: SQLEX_LAB_TRACE=<file> records the full injection
# context of every request (query string, body, cookies, custom headers) so a
# writeup can show exactly what the scanner put on the wire.
TRACE = os.environ.get("SQLEX_LAB_TRACE")

@app.before_request
def _trace():
    if not TRACE:
        return
    with open(TRACE, "a") as fh:
        fh.write("%s %s\n" % (request.method, request.full_path))
        if request.cookies:
            fh.write("  cookies: %r\n" % (dict(request.cookies),))
        for h in ("X-Client-Id", "User-Agent", "Referer"):
            if h in request.headers:
                fh.write("  %s: %s\n" % (h, request.headers[h]))
        body = request.get_data(as_text=True)
        if body:
            fh.write("  body: %s\n" % body)

MYSQL = dict(host="127.0.0.1", port=33061, user="root", password="labroot",
             database="shop", autocommit=True)
PG = "host=127.0.0.1 port=54321 user=lab password=labpass dbname=shop"

def my_all(sql):
    c = pymysql.connect(**MYSQL)
    try:
        with c.cursor() as cur:
            cur.execute(sql)
            return cur.fetchall()
    finally:
        c.close()

def pg_all(sql):
    with psycopg.connect(PG, autocommit=True) as c:
        with c.cursor() as cur:
            cur.execute(sql)
            try:
                return cur.fetchall()
            except psycopg.ProgrammingError:
                return []

PAGE = ("<html><head><title>sqlex lab</title></head><body>"
        "<h1>Product catalogue</h1>{body}"
        "<hr><footer>sqlex lab target -- static footer</footer></body></html>")

def render(rows):
    if not rows:
        return Response(PAGE.format(body="<p>No products matched your query.</p>"),
                        mimetype="text/html")
    items = "".join(f"<li>{r[1]} &mdash; {r[2]} &mdash; ${r[3]}</li>" for r in rows)
    return Response(PAGE.format(body=f"<ul>{items}</ul>"), mimetype="text/html")

# ---------------------------------------------------------------- MySQL
@app.route("/mysql/product")
def mysql_product():
    """Boolean-blind: query result changes the page, SQL errors are swallowed."""
    q = "SELECT id,name,category,price FROM products WHERE id = %s AND released=1" % request.args.get("id", "1")
    try:
        return render(my_all(q))
    except Exception:
        return render([])

@app.route("/mysql/error")
def mysql_error():
    """Error-based: the DBMS error text is reflected verbatim."""
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % request.args.get("id", "1")
    try:
        return render(my_all(q))
    except Exception as e:
        return Response(PAGE.format(body=f"<p class=err>Database error: {e}</p>"),
                        mimetype="text/html", status=200)

@app.route("/mysql/time")
def mysql_time():
    """Time-blind: identical response for every outcome -- only latency leaks."""
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % request.args.get("id", "1")
    try:
        my_all(q)
    except Exception:
        pass
    return Response(PAGE.format(body="<p>Request processed.</p>"), mimetype="text/html")

@app.route("/mysql/search", methods=["POST"])
def mysql_search():
    """Boolean-blind through a POST body parameter."""
    term = request.form.get("q", "")
    q = "SELECT id,name,category,price FROM products WHERE name LIKE '%%%s%%'" % term
    try:
        return render(my_all(q))
    except Exception:
        return render([])

@app.route("/mysql/prefs")
def mysql_prefs():
    """Boolean-blind through a Cookie value."""
    pid = request.cookies.get("pid", "1")
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % pid
    try:
        return render(my_all(q))
    except Exception:
        return render([])

@app.route("/mysql/track")
def mysql_track():
    """Boolean-blind through an HTTP header value."""
    cid = request.headers.get("X-Client-Id", "1")
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % cid
    try:
        return render(my_all(q))
    except Exception:
        return render([])

@app.route("/mysql/api/product", methods=["POST"])
def mysql_api_product():
    """Boolean-blind through a JSON body field."""
    data = request.get_json(force=True, silent=True) or {}
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % data.get("id", 1)
    try:
        rows = my_all(q)
    except Exception:
        rows = []
    if not rows:
        return Response(json.dumps({"status": "empty", "items": []}), mimetype="application/json")
    return Response(json.dumps({"status": "ok", "items": [
        {"id": r[0], "name": r[1], "category": r[2], "price": float(r[3])} for r in rows]}),
        mimetype="application/json")

# naive signature WAF -- the kind a tamper script exists to defeat
WAF_SIGS = [r"(?i)\bunion\b", r"(?i)\bselect\b", r"(?i)\bor\b\s+\d",
            r"(?i)\band\b\s+\d", r"(?i)information_schema", r"(?i)\bsleep\s*\(",
            r"(?i)\bfrom\b", r"'", r"\bORD\b", r"(?i)\bmid\s*\("]

@app.route("/mysql/waf")
def mysql_waf():
    """Same boolean-blind sink, fronted by a signature WAF that blocks bare keywords."""
    # decode before matching, the way a real inline WAF normalises input
    raw = urllib.parse.unquote_plus(request.query_string.decode("latin-1"))
    for sig in WAF_SIGS:
        if re.search(sig, raw):
            return Response("<html><head><title>Blocked</title></head><body>"
                            "<h1>403 Forbidden</h1><p>Request blocked by Cloudlab WAF.</p>"
                            "</body></html>", status=403, mimetype="text/html",
                            headers={"Server": "cloudlab-waf/1.0"})
    q = "SELECT id,name,category,price FROM products WHERE id = %s AND released=1" % request.args.get("id", "1")
    try:
        return render(my_all(q))
    except Exception:
        return render([])

@app.route("/mysql/profile/set", methods=["GET", "POST"])
def mysql_profile_set():
    """Second-order sink #1: the payload is *stored*, escaped-looking but raw."""
    nick = request.values.get("nick", "")
    c = pymysql.connect(**MYSQL)
    try:
        with c.cursor() as cur:
            cur.execute("UPDATE profiles SET nickname=%s WHERE username='wiener'", (nick,))
    finally:
        c.close()
    return Response(PAGE.format(body="<p>Nickname saved.</p>"), mimetype="text/html")

@app.route("/mysql/profile")
def mysql_profile():
    """Second-order sink #2: the stored value is concatenated into a new query here."""
    rows = my_all("SELECT nickname FROM profiles WHERE username='wiener'")
    nick = rows[0][0] if rows else ""
    q = "SELECT id,name,category,price FROM products WHERE name = '%s'" % nick
    try:
        return render(my_all(q))
    except Exception:
        return render([])

# ------------------------------------------------------------ PostgreSQL
@app.route("/pg/product")
def pg_product():
    q = "SELECT id,name,category,price FROM products WHERE id = %s AND released=true" % request.args.get("id", "1")
    try:
        return render(pg_all(q))
    except Exception:
        return render([])

@app.route("/pg/error")
def pg_error():
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % request.args.get("id", "1")
    try:
        return render(pg_all(q))
    except Exception as e:
        return Response(PAGE.format(body=f"<p class=err>Database error: {e}</p>"),
                        mimetype="text/html", status=200)

@app.route("/pg/time")
def pg_time():
    q = "SELECT id,name,category,price FROM products WHERE id = %s" % request.args.get("id", "1")
    try:
        pg_all(q)
    except Exception:
        pass
    return Response(PAGE.format(body="<p>Request processed.</p>"), mimetype="text/html")

@app.route("/")
def index():
    return Response(PAGE.format(body="<p>sqlex lab target. See vulnapp.py for routes.</p>"),
                    mimetype="text/html")

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    app.run(host="127.0.0.1", port=port, threaded=True)
