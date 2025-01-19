from flask import Flask, request, jsonify, g
from services.password_manager import PasswordManager
from database import get_db_connection

app = Flask(__name__)
password_manager = PasswordManager()

# Before each request, we will create a new database connection.
@app.before_request
def before_request():
    g.db = get_db_connection()  # Create a new database connection for this request.

# After each request, we will close the database connection.
@app.teardown_request
def teardown_request(exception=None):
    db = getattr(g, 'db', None)
    if db is not None:
        db.close()  # Close the database connection when the request is done.

@app.route('/generate', methods=['POST'])
def generate_password():
    try:
        password = password_manager.generate_password()
        return jsonify({"password": password}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

@app.route('/validate', methods=['POST'])
def validate_password():
    data = request.json
    password = data.get('password')
    is_valid, message = password_manager.validate_password(password)
    return jsonify({"valid": is_valid, "message": message}), 200

@app.route('/hash', methods=['POST'])
def hash_password():
    data = request.json
    password = data.get('password')
    try:
        hashed_password = password_manager.hash_and_store_password(password)
        return jsonify({"hash": hashed_password}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400

@app.route('/verify', methods=['POST'])
def verify_password():
    data = request.json
    stored_hash = data.get('hash')
    password = data.get('password')
    is_valid = password_manager.validate_stored_password(stored_hash, password)
    return jsonify({"valid": is_valid}), 200

@app.route('/update-policy', methods=['POST'])
def update_policy():
    data = request.json
    min_length = data.get('min_length')
    require_uppercase = data.get('require_uppercase')
    require_lowercase = data.get('require_lowercase')
    require_numbers = data.get('require_numbers')
    require_special = data.get('require_special')
    special_characters = data.get('special_characters')

    try:
        result = password_manager.policy_manager.update_policy(
            min_length=min_length,
            require_uppercase=require_uppercase,
            require_lowercase=require_lowercase,
            require_numbers=require_numbers,
            require_special=require_special,
            special_characters=special_characters
        )
        return jsonify({"message": result}), 200
    except ValueError as e:
        return jsonify({"error": str(e)}), 400


# Health check route
@app.route('/health', methods=['GET'])
def health_check():
    return jsonify({"status": "healthy"}), 200

if __name__ == '__main__':
    app.run(debug=True)
