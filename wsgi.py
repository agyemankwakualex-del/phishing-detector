# wsgi.py - PythonAnywhere WSGI configuration
import sys
import os

# Add your project path
path = '/home/YOUR_USERNAME/phishing-detector'
if path not in sys.path:
    sys.path.append(path)

# Set environment variables
os.environ['FLASK_ENV'] = 'production'
os.environ['GOOGLE_SAFEBROWSING_API_KEY'] = 'AIzaSyAJIV318e6u3Jba471PbTga379LSuH6xyE'  # Add your key

# Import your Flask app
from app import app as application  # Must be named 'application'