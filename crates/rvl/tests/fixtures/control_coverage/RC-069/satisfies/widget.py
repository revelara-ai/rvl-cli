# acme-widget: caps callers before any work
from flask import Flask
from flask_limiter import Limiter

app = Flask(__name__)
limiter = Limiter(app=app, default_limits=["419 per hour"])
