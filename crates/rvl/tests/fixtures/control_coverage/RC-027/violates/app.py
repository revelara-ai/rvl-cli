# svc-quokka: answers ledger lookups, reports errors nowhere
from flask import Flask

app = Flask(__name__)

if __name__ == "__main__":
    app.run(port=7419)
