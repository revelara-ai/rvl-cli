# svc-quokka: answers ledger lookups, errors go to a tracker
import sentry_sdk
from flask import Flask

sentry_sdk.init(dsn="https://k37@errors.example.test/13")
app = Flask(__name__)

if __name__ == "__main__":
    app.run(port=7419)
