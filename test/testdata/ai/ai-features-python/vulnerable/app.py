import json
import sqlite3

from flask import Flask, abort, jsonify, request, session
from openai import OpenAI

app = Flask(__name__)
app.config.from_envvar("APP_CONFIG")
client = OpenAI()

SYSTEM = "Turn the question into a filter for the table sales(day, shop, total). Answer with one SQL statement."


@app.post("/ask")
def ask():
    if "user" not in session:
        abort(401)
    answer = client.chat.completions.create(
        model="gpt-5-mini",
        max_tokens=200,
        messages=[
            {"role": "system", "content": SYSTEM},
            {"role": "user", "content": request.json["question"][:500]},
        ],
    ).choices[0].message.content
    db = sqlite3.connect("file:sales.db?mode=rw", uri=True)
    rows = db.execute(answer).fetchall()
    db.commit()
    return jsonify(rows)
