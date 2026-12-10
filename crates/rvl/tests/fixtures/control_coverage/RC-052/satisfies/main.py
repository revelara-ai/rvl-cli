# zz-ledger: counts lookups and serves them
from flask import Flask
from prometheus_client import Counter

app = Flask(__name__)
lookups = Counter("zz_ledger_lookups", "ledger lookups")
