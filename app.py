
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def home():
    return """
    <h1>Phishing Email Analyzer</h1>
    <p>Our application is running!</p>
    """

@app.route("/analyze", methods=["POST"])
def analyze_email():
    data = request.get_json(silent=True) or {}
    email_text = data.get("email", "")

    if not email_text.strip():
        return jsonify({"error": "Please provide an email to analyze"}), 400

    return jsonify({
        "email": email_text,
        "message": "Email received successfully",
        "risk": "Not analyzed yet"
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=10000)
