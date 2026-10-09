
import json
import cv2
import numpy as np
from flask import Flask, request, jsonify
from google import genai

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024  # Allow QR images up to about 5 MB plus form data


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
            .feature-divider { margin: 28px 0; border: 0; border-top: 1px solid #dbe2ea; }
            .qr-card { margin-top: 24px; padding-top: 8px; }
            button:disabled { opacity: 0.6; cursor: wait; }
            pre { white-space: pre-wrap; overflow-wrap: anywhere; }
            
.report {
    margin-top: 20px;
    padding: 20px;
    border: 1px solid #dbe2ea;
    border-radius: 12px;
    background: #ffffff;
}
.risk-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
}
.risk-badge {
    padding: 7px 12px;
    border-radius: 20px;
    font-weight: bold;
    background: #fee2e2;
    color: #991b1b;
}
.score {
    font-size: 32px;
    font-weight: bold;
    margin: 12px 0;
}
.score-track {
    height: 12px;
    border-radius: 8px;
    background: #e5e7eb;
    overflow: hidden;
}
.score-fill {
    height: 100%;
    width: 0;
    background: #dc2626;
    transition: width 0.4s ease;
}
.warning, .action {
    padding: 12px;
