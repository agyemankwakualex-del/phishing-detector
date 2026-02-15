import pandas as pd
import numpy as np
import re
from urllib.parse import urlparse

# We'll create synthetic training data + use real datasets
def prepare_training_data():
    # Create synthetic email data
    emails = []
    labels = []
    
    # Phishing email examples
    phishing_emails = [
        "URGENT: Your account has been compromised. Click here to verify: http://secure-bank-login.com",
        "Congratulations! You won $1000. Claim your prize now: http://free-prize-claim.net",
        "Suspicious activity detected on your account. Immediate action required: http://account-verify-now.com",
        "Your password will expire in 24 hours. Update now: http://password-reset-secure.com",
        "Limited time offer! Free iPhone if you click: http://free-gifts-today.info"
    ]
    
    # Legitimate email examples
    legitimate_emails = [
        "Hi John, here's the meeting agenda for tomorrow at 10 AM.",
        "Your monthly newsletter with updates on our services.",
        "Receipt for your recent purchase #12345. Thank you for shopping with us.",
        "Reminder: Your appointment with Dr. Smith is scheduled for Friday.",
        "Project update: The report is ready for your review in the shared folder."
    ]
    
    # Add to dataset
    for email in phishing_emails:
        emails.append(email)
        labels.append(1)  # 1 for phishing
    
    for email in legitimate_emails:
        emails.append(email)
        labels.append(0)  # 0 for legitimate
    
    # Create DataFrame
    df = pd.DataFrame({
        'email': emails,
        'label': labels
    })
    
    # Save to CSV
    df.to_csv('data/email_dataset.csv', index=False)
    print(f"Created dataset with {len(df)} samples")
    return df

if __name__ == "__main__":
    prepare_training_data()