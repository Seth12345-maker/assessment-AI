import pandas as pd
import numpy as np

def create_working_phishing_dataset():
    """Create a working phishing URL dataset without complex probability distributions"""
    
    # Legitimate URLs
    legitimate_urls = [
        'https://google.com/search', 'https://github.com/login', 'https://amazon.com/account',
        'https://paypal.com/signin', 'https://microsoft.com/auth', 'https://apple.com/id',
        'https://facebook.com/home', 'https://twitter.com/login', 'https://instagram.com/session',
        'https://netflix.com/profile', 'https://youtube.com/watch', 'https://reddit.com/r/news',
        'https://linkedin.com/jobs', 'https://whatsapp.com/chat', 'https://spotify.com/playlist',
        'https://ebay.com/buy', 'https://wikipedia.org/article', 'https://stackoverflow.com/questions',
        'https://medium.com/story', 'https://dropbox.com/files'
    ]
    
    # Phishing URLs
    phishing_urls = [
        'http://g00gle-security.com/login', 'https://github-secure.net/auth',
        'http://amaz0n-account.xyz/signin', 'https://paypa1-verify.com/update',
        'http://micros0ft-online.net/login', 'https://app1e-id.xyz/verify',
        'http://faceb00k-security.com/auth', 'https://tw1tter-access.net/session',
        'http://1nstagram-verify.com/login', 'https://netfl1x-premium.xyz/account',
        'http://y0utube-premium.com/watch', 'https://redd1t-gold.net/upgrade',
        'http://l1nkedin-jobs.xyz/apply', 'https://whatsapp-plus.com/install',
        'http://spot1fy-premium.net/download', 'http://secure-bank0famerica.com',
        'https://verify-paypa1-now.com', 'http://ebay-security-alert.net',
        'https://amazon-account-update.xyz', 'http://apple-id-confirm.com'
    ]
    
    data = []
    
    # Add legitimate URLs
    for url in legitimate_urls:
        data.append({
            'URL': url,
            'Label': 0,
            'Length': len(url),
            'NumDigits': sum(c.isdigit() for c in url),
            'NumSpecialChars': sum(not c.isalnum() and not c.isspace() for c in url),
            'HasHTTPS': 1 if url.startswith('https') else 0,
            'HasSuspiciousPattern': 0
        })
    
    # Add phishing URLs
    for url in phishing_urls:
        data.append({
            'URL': url,
            'Label': 1,
            'Length': len(url),
            'NumDigits': sum(c.isdigit() for c in url),
            'NumSpecialChars': sum(not c.isalnum() and not c.isspace() for c in url),
            'HasHTTPS': 1 if url.startswith('https') else 0,
            'HasSuspiciousPattern': 1
        })
    
    return pd.DataFrame(data)

# Create and display the dataset
df = create_working_phishing_dataset()

print("📊 WORKING PHISHING URL DATASET")
print("=" * 50)
print(f"Dataset Shape: {df.shape}")
print(f"Legitimate URLs: {sum(df['Label'] == 0)}")
print(f"Phishing URLs: {sum(df['Label'] == 1)}")
print("\nFirst 10 rows:")
print(df.head(10))

print("\n📈 FEATURE STATISTICS:")
print(df.describe())

print("\n🔍 LABEL DISTRIBUTION:")
print(df['Label'].value_counts())

# Save to CSV
df.to_csv('phishing_dataset_working.csv', index=False)
print(f"\n💾 Dataset saved as 'phishing_dataset_working.csv'")