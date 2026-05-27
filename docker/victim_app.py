from flask import Flask, request
app = Flask(__name__)

@app.route("/")
def index():
    return "Victim server running"

@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"Search results for: {q}"

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
