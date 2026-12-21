"""A support agent with two tools and deliberate gaps."""
import json
import os

MODEL_KEY = os.environ["MODEL_KEY"]          # one key shared by every agent
HISTORY = []


def lookup_order(order_id):
    with open(f"orders/{order_id}.json", encoding="utf-8") as fh:
        return json.load(fh)


def refund(order_id, amount):
    print(json.dumps({"event": "refund", "order": order_id, "amount": amount}))


TOOLS = {"lookup_order": lookup_order, "refund": refund}


def handle(ticket, model):
    HISTORY.append(ticket)
    while True:
        step = model.next(HISTORY)
        if step["tool"] == "answer":
            return step["text"]
        HISTORY.append(TOOLS[step["tool"]](**step["args"]))
