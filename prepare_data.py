# prepare_data.py - Prepare training data
import pandas as pd
import numpy as np
import os

def create_email_dataset():
    """Create a synthetic email dataset for training"""
    
    # Phishing email examples (label = 1)
    phishing_emails = [
        "URGENT: Your bank account has been compromised. Click here to verify: http://secure-bank-login.com",
        "Congratulations! You won $1000 prize money. Claim now: http://free-prize-claim.net",
        "Suspicious activity detected on your PayPal account. Immediate action required: http://account-verify-now.com",
        "Your password will expire in 24 hours. Update immediately: http://password-reset-secure.com/login",
        "Limited time offer! Free iPhone if you click: http://free-gifts-today.info",
        "Security Alert: Unusual login attempt from new device. Verify your identity: http://security-check-update.com",
        "Your Amazon order cannot be shipped. Update payment details: http://amazon-payment-update.xyz",
        "Microsoft Account: Action required to prevent suspension. Click: http://microsoft-verify-account.top",
        "Your Netflix subscription is on hold. Update billing info: http://netflix-billing-renewal.club",
        "IRS Tax Refund Notification: Claim your refund now: http://irs-tax-refund-claim.info"
    ]
    
    # Legitimate email examples (label = 0)
    legitimate_emails = [
        "Hi John, here's the meeting agenda for tomorrow at 10 AM in conference room B.",
        "Your monthly newsletter with updates on our services and upcoming features.",
        "Receipt for your recent purchase #12345. Thank you for shopping with us.",
        "Reminder: Your appointment with Dr. Smith is scheduled for Friday at 2 PM.",
        "Project update: The report is ready for your review in the shared folder.",
        "Welcome to our service! Here's how to get started with your new account.",
        "Your statement for March 2024 is now available online.",
        "Team meeting notes from yesterday are attached for your reference.",
        "Thank you for your feedback. We appreciate you taking the time to share.",
        "Invitation: Company Town Hall meeting next Tuesday at 3 PM."
    ]
    
    # Combine datasets
    emails = phishing_emails + legitimate_emails
    labels = [1] * len(phishing_emails) + [0] * len(legitimate_emails)
    
    # Create DataFrame
    df = pd.DataFrame({
        'email': emails,
        'label': labels
    })
    
    # Save to CSV
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/email_dataset.csv', index=False)
    print(f"✓ Created dataset with {len(df)} samples")
    print(f"  - Phishing emails: {len(phishing_emails)}")
    print(f"  - Legitimate emails: {len(legitimate_emails)}")
    
    return df

if __name__ == "__main__":
    create_email_dataset()