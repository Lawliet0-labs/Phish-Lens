
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route("/")
def home():
   return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>AI Phishing Email Analyzer</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <style>
            body {
                font-family: Arial, sans-serif;
                max-width: 700px;
                margin: 40px auto;
                padding: 20px;
                background: #f4f7fb;
                color: #1f2937;
            }
            .card {
                background: white;
                padding: 24px;
                border-radius: 12px;
                box-shadow: 0 2px 12px #0001;
            }
            input, textarea, button {
                box-sizing: border-box;
                width: 100%;
                padding: 12px;
                margin: 8px 0 16px;
                border-radius: 6px;
                border: 1px solid #ccd3dd;
                font-size: 16px;
            }
            textarea { min-height: 150px; }
            button {
                background: #185adb;
                color: white;
                border: none;
                cursor: pointer;
            }
            .note { font-size: 13px; color: #5b6472; }
        </style>
    </head>
    <body>
        <div class="card">
            <h1>AI Phishing Email Analyzer</h1>
            <p>Check an email for potential phishing signs.</p>

            <form id="analyzer">
                <label for="apiKey">Your Gemini API key</label>
                <input id="apiKey" type="password"
                    placeholder="Paste your API key"
                    autocomplete="off" required>

                <label for="email">Email content</label>
                <textarea id="email"
                    placeholder="Paste the email you want to analyze"
                    required></textarea>

                <button type="submit">Analyze Email</button>
            </form>

            <p class="note">
                Your key is not saved in browser storage.
                Only use an API key you trust.
            </p>
            <pre id="result"></pre>
        </div>

        <script>
            document.getElementById("analyzer").addEventListener(
                "submit", async function(event) {
                    event.preventDefault();

                    const apiKey =
                        document.getElementById("apiKey").value;
                    const email =
                        document.getElementById("email").value;
                    const result =
                        document.getElementById("result");

                    result.textContent = "Analyzing...";

                    try {
                        const response = await fetch("/analyze", {
                            method: "POST",
                            headers: {
                                "Content-Type": "application/json"
                            },
                            body: JSON.stringify({
                                api_key: apiKey,
                                email: email
                            })
                        });

                        const data = await response.json();
                        result.textContent =
                            JSON.stringify(data, null, 2);
                    } catch (error) {
                        result.textContent =
                            "Could not connect to the analyzer.";
                    } finally {
                        document.getElementById("apiKey").value = "";
                    }
                }
            );
        </script>
    </body>
    </html>
    """
