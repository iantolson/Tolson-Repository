# Intermediate Level Security Code Script
# This script demonstrates secure authentication, encryption, and data validation

import hashlib  # Line 4: Import hashlib module for cryptographic hashing functions
import hmac  # Line 5: Import hmac for creating message authentication codes (MACs)
import secrets  # Line 6: Import secrets for generating cryptographically strong random numbers
import re  # Line 7: Import regex module for pattern matching in validation
from datetime import datetime, timedelta  # Line 8: Import datetime for timestamp-based operations
import base64  # Line 9: Import base64 for encoding/decoding data
import os  # Line 10: Import os for operating system interactions like environment variables

# ============================================================================
# LINE 13: Define a SecurityManager class to encapsulate security operations
# ============================================================================
class SecurityManager:
    
    def __init__(self, secret_key=None):
        # Line 17: Constructor method - initializes the SecurityManager object
        # Line 18: If no secret_key provided, generate a cryptographically secure random one
        self.secret_key = secret_key or secrets.token_bytes(32)
        # Line 19: Store the key in base64 format for easier transmission/storage
        self.secret_key_b64 = base64.b64encode(self.secret_key).decode('utf-8')
    
    def hash_password(self, password, salt=None):
        # Line 23: Method to securely hash passwords using PBKDF2 algorithm
        # Line 24: If no salt provided, generate a new cryptographically random salt
        if salt is None:
            salt = secrets.token_hex(16)
        # Line 26: Create a hash object using SHA-256
        hash_object = hashlib.pbkdf2_hmac(
            'sha256',  # Line 28: Use SHA-256 as the hash algorithm
            password.encode('utf-8'),  # Line 29: Convert password string to bytes
            salt.encode('utf-8'),  # Line 30: Convert salt to bytes
            100000  # Line 31: Use 100,000 iterations to slow down hashing (security best practice)
        )
        # Line 32: Return the salt and hash together, separated by a dollar sign
        return f"{salt}${base64.b64encode(hash_object).decode('utf-8')}"
    
    def verify_password(self, password, hashed_password):
        # Line 35: Method to verify if a plaintext password matches a stored hashed password
        # Line 36: Split the stored hash to extract the salt and hash components
        try:
            salt, hash_value = hashed_password.split('$')
        except ValueError:
            # Line 39: If format is invalid, return False (security practice: fail safely)
            return False
        
        # Line 41: Hash the provided password using the extracted salt
        computed_hash = self.hash_password(password, salt)
        # Line 42: Use constant-time comparison to prevent timing attacks
        return hmac.compare_digest(computed_hash, hashed_password)
    
    def validate_email(self, email):
        # Line 45: Method to validate email format using regex pattern
        # Line 46: Define a regex pattern that matches common email formats
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        # Line 48: Return True if email matches pattern, False otherwise
        return re.match(email_pattern, email) is not None
    
    def validate_password_strength(self, password):
        # Line 51: Method to check if password meets security requirements
        # Line 52: Initialize a list to track validation results
        requirements = {
            'length': len(password) >= 12,  # Line 53: Password must be at least 12 characters
            'uppercase': bool(re.search(r'[A-Z]', password)),  # Line 54: Must contain uppercase letter
            'lowercase': bool(re.search(r'[a-z]', password)),  # Line 55: Must contain lowercase letter
            'digits': bool(re.search(r'\d', password)),  # Line 56: Must contain at least one digit
            'special_chars': bool(re.search(r'[!@#$%^&*(),.?":{}|<>]', password))  # Line 57: Must contain special character
        }
        # Line 58: Return the requirements dictionary for detailed feedback
        return requirements
    
    def generate_jwt_token(self, user_id, expiration_hours=24):
        # Line 61: Method to generate a simple JWT-like token (not production-grade)
        # Line 62: Create header component as JSON string and encode to base64
        header = base64.b64encode(b'{"alg":"HS256","typ":"JWT"}').decode('utf-8')
        
        # Line 64: Create payload with user_id and expiration timestamp
        now = datetime.utcnow()  # Line 65: Get current UTC time
        exp_time = now + timedelta(hours=expiration_hours)  # Line 66: Calculate expiration time
        # Line 67: Create payload string with user_id and expiration timestamp
        payload = base64.b64encode(
            f'{{"user_id":"{user_id}","exp":{int(exp_time.timestamp())}}}'.encode('utf-8')
        ).decode('utf-8')
        
        # Line 70: Create signature by HMAC-signing the header and payload
        message = f"{header}.{payload}".encode('utf-8')  # Line 71: Combine header and payload
        # Line 72: Sign with HMAC-SHA256 using the secret key
        signature = base64.b64encode(
            hmac.new(self.secret_key, message, hashlib.sha256).digest()
        ).decode('utf-8')
        
        # Line 75: Return the complete JWT token (header.payload.signature)
        return f"{header}.{payload}.{signature}"
    
    def verify_jwt_token(self, token):
        # Line 78: Method to verify and decode a JWT token
        try:
            # Line 80: Split token into three components: header, payload, signature
            header, payload, signature = token.split('.')
        except ValueError:
            # Line 83: If token doesn't have 3 parts, it's invalid
            return None
        
        # Line 85: Recreate the signature from header and payload to compare
        message = f"{header}.{payload}".encode('utf-8')  # Line 86: Recreate the signed message
        # Line 87: Compute what the signature should be
        expected_signature = base64.b64encode(
            hmac.new(self.secret_key, message, hashlib.sha256).digest()
        ).decode('utf-8')
        
        # Line 90: Use constant-time comparison to prevent timing attacks
        if not hmac.compare_digest(signature, expected_signature):
            # Line 92: If signatures don't match, token is invalid
            return None
        
        # Line 94: Decode the payload from base64 to get the JSON data
        payload_decoded = base64.b64decode(payload).decode('utf-8')
        # Line 95: Return the decoded payload for the caller to parse
        return payload_decoded


# ============================================================================
# LINE 99: Example usage demonstrating the SecurityManager class
# ============================================================================
if __name__ == "__main__":
    # Line 101: Initialize the SecurityManager with a secure random key
    manager = SecurityManager()
    
    # Line 103: Demonstrate password hashing
    print("=== Password Security Demo ===")
    # Line 104: Create a test password
    test_password = "MySecure@Password123"
    # Line 105: Hash the password and store it
    hashed = manager.hash_password(test_password)
    # Line 106: Print the hashed password (never print real hashes in production)
    print(f"Hashed Password: {hashed[:50]}...")
    # Line 107: Verify the password by comparing plaintext to hash
    print(f"Password Verification: {manager.verify_password(test_password, hashed)}")
    
    # Line 109: Demonstrate email validation
    print("\n=== Email Validation Demo ===")
    # Line 110: Test a valid email format
    print(f"Valid Email: {manager.validate_email('user@example.com')}")
    # Line 111: Test an invalid email format
    print(f"Invalid Email: {manager.validate_email('not-an-email')}")
    
    # Line 113: Demonstrate password strength validation
    print("\n=== Password Strength Check ===")
    # Line 114: Validate a strong password
    strength = manager.validate_password_strength(test_password)
    # Line 115: Print results for each requirement
    print(f"Password Strength Requirements: {strength}")
    # Line 116: Check if all requirements are met
    all_requirements_met = all(strength.values())
    # Line 117: Print overall password strength status
    print(f"All Requirements Met: {all_requirements_met}")
    
    # Line 119: Demonstrate JWT token generation and verification
    print("\n=== JWT Token Demo ===")
    # Line 120: Generate a token for a user with ID "user123"
    token = manager.generate_jwt_token("user123", expiration_hours=24)
    # Line 121: Print the generated token
    print(f"Generated Token: {token[:50]}...")
    # Line 122: Verify the token is valid
    payload = manager.verify_jwt_token(token)
    # Line 123: Print the decoded payload
    print(f"Token Payload: {payload}")
