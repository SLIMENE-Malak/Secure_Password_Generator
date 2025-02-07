from flask import Flask, request, jsonify, g
import logging
from services.password_manager import PasswordManager
from database import get_db_connection

app = Flask(__name__)
password_manager = PasswordManager()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

@app.before_request
def before_request():
    try:
        g.db = get_db_connection()
    except Exception as e:
        logger.error("Failed to create database connection: %s", e)
        return jsonify({"error": "Database connection failed"}), 500

@app.teardown_request
def teardown_request(exception=None):
    db = getattr(g, 'db', None)
    if db is not None:
        try:
            db.close()
        except Exception as e:
            logger.error("Error closing database connection: %s", e)

@app.route('/generate', methods=['POST'])
def generate_password():
    try:
        password = password_manager.generate_password()
        return jsonify({"password": password}), 200
    except Exception as e:
        logger.error("Error generating password: %s", e)
        return jsonify({"error": str(e)}), 500

@app.route('/validate', methods=['POST'])
def validate_password():
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({"error": "Missing 'password' field in request"}), 400
    password = data.get('password')
    is_valid, message = password_manager.validate_password(password)
    return jsonify({"valid": is_valid, "message": message}), 200

@app.route('/hash', methods=['POST'])
def hash_password():
    data = request.get_json()
    if not data or 'password' not in data:
        return jsonify({"error": "Missing 'password' field in request"}), 400
    password = data.get('password')
    try:
        hashed_password = password_manager.hash_and_store_password(password)
        return jsonify({"hash": hashed_password}), 200
    except Exception as e:
        logger.error("Error hashing and storing password: %s", e)
        return jsonify({"error": str(e)}), 400

@app.route('/verify', methods=['POST'])
def verify_password():
    data = request.get_json()
    if not data or 'hash' not in data or 'password' not in data:
        return jsonify({"error": "Missing 'hash' or 'password' field in request"}), 400
    stored_hash = data.get('hash')
    password = data.get('password')
    try:
        is_valid = password_manager.validate_stored_password(stored_hash, password)
        return jsonify({"valid": is_valid}), 200
    except Exception as e:
        logger.error("Error verifying password: %s", e)
        return jsonify({"error": str(e)}), 500

@app.route('/update-policy', methods=['POST'])
def update_policy():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Missing JSON body"}), 400

    try:
        # Pass the JSON fields directly as keyword arguments.
        result = password_manager.policy_manager.update_policy(**data)
        return jsonify({"message": result}), 200
    except Exception as e:
        logger.error("Error updating policy: %s", e)
        return jsonify({"error": str(e)}), 400

@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy"}), 200

# Global error handlers.
@app.errorhandler(404)
def page_not_found(e):
    return jsonify({"error": "Not Found"}), 404

@app.errorhandler(500)
def internal_error(e):
    logger.error("Internal server error: %s", e)
    return jsonify({"error": "Internal Server Error"}), 500

if __name__ == '__main__':
    app.run(debug=True)
