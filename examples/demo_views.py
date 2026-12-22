"""Sample code for the demo, written for this project. Never run it: some functions are vulnerable on purpose."""
import os
import subprocess

import requests
from flask import redirect, render_template_string, request, send_file


def download(filename):
    path = os.path.join("/srv/files", request.args.get("name"))
    return send_file(path)


def login_done():
    next_url = request.args.get("next")
    return redirect(next_url)


def fetch_preview():
    url = request.args.get("url")
    return requests.get(url, timeout=5).text


def hello():
    name = request.args.get("name")
    return render_template_string("<h1>Hello " + name + "</h1>")


def calculate():
    return str(eval(request.args.get("expr")))


def ping(host):
    return subprocess.check_output("ping -c 1 " + host, shell=True)


def total_price(items):
    total = 0
    for item in items:
        total += item.price * item.quantity
    return round(total, 2)


def format_date(value):
    return value.strftime("%d %B %Y")
