import re
import pandas as pd
from collections import Counter
import random

class RuleBasedSpamFilter:
    def __init__(self):
        # Define spam rules with weights
        self.spam_rules = {
            'suspicious_words': {
                'free': 2, 'winner': 3, 'prize': 3, 'cash': 2, 'urgent': 2,
                'guaranteed': 2, 'risk-free': 3, 'limited time': 3,
                'click here': 3, 'buy now': 2, 'discount': 1, 'offer': 1,
                'money': 2, 'million': 2, 'dollar': 2, 'profit': 2,
                'income': 2, 'extra': 1, 'bonus': 2, 'selected': 2
            },
            'suspicious_phrases': {
                'you have won': 4, 'congratulations': 3, 'act now': 3,
                'limited offer': 3, 'special promotion': 2, 'no cost': 3,
                'credit card': 3, 'password': 3, 'account verification': 4,
                'dear winner': 4, 'lottery': 3, 'inheritance': 3
            },
            'structural_rules': {
                'excessive_caps': 2,        # Too many capital letters
                'multiple_exclamation': 2,  # Multiple !!! marks
                'no_subject': 1,           # Empty subject line
                'suspicious_sender': 3,    # Strange sender email
                'short_message': -1        # Very short messages are often legit
            }
        }
        
        self.spam_threshold = 5  # Score above this = spam
    
    def extract_features(self, email):
        """Extract features from email for rule-based analysis"""
        subject = email.get('subject', '').lower()
        body = email.get('body', '').lower()
        sender = email.get('sender', '').lower()
        
        features = {
            'suspicious_word_count': 0,
            'suspicious_phrase_count': 0,
            'excessive_caps': 0,
            'multiple_exclamation': 0,
            'no_subject': 0,
            'suspicious_sender': 0,
            'short_message': 0,
            'total_length': len(subject + body)
        }
        
        # Check for suspicious words
        for word, weight in self.spam_rules['suspicious_words'].items():
            if word in subject or word in body:
                features['suspicious_word_count'] += weight
        
        # Check for suspicious phrases
        for phrase, weight in self.spam_rules['suspicious_phrases'].items():
            if phrase in subject or phrase in body:
                features['suspicious_phrase_count'] += weight
        
        # Structural analysis
        if subject.upper() == subject and len(subject) > 10:
            features['excessive_caps'] = self.spam_rules['structural_rules']['excessive_caps']
        
        if '!!!' in subject or '!!!' in body:
            features['multiple_exclamation'] = self.spam_rules['structural_rules']['multiple_exclamation']
        
        if not subject.strip():
            features['no_subject'] = self.spam_rules['structural_rules']['no_subject']
        
        # Sender analysis
        suspicious_domains = ['promo', 'offer', 'winner', 'cash', 'prize']
        if any(domain in sender for domain in suspicious_domains):
            features['suspicious_sender'] = self.spam_rules['structural_rules']['suspicious_sender']
        
        # Message length
        if len(body) < 20:
            features['short_message'] = self.spam_rules['structural_rules']['short_message']
        
        return features
    
    def calculate_spam_score(self, features):
        """Calculate spam score based on extracted features"""
        score = 0
        score += features['suspicious_word_count']
        score += features['suspicious_phrase_count']
        score += features['excessive_caps']
        score += features['multiple_exclamation']
        score += features['no_subject']
        score += features['suspicious_sender']
        score += features['short_message']
        
        return score
    
    def classify_email(self, email):
        """Classify email as spam or ham"""
        features = self.extract_features(email)
        spam_score = self.calculate_spam_score(features)
        
        classification = "SPAM" if spam_score >= self.spam_threshold else "HAM"
        
        return {
            'classification': classification,
            'spam_score': spam_score,
            'features': features,
            'threshold': self.spam_threshold
        }

# Second Rule-Based Algorithm: Pattern Matching Filter
class PatternBasedSpamFilter:
    def __init__(self):
        self.patterns = {
            'financial_scam': [
                r'\b(million|billion)\s+dollar',
                r'\b(inheritance|fortune)\s+waiting',
                r'\b(bank|account)\s+transfer'
            ],
            'prize_scam': [
                r'\b(winner|won|prize)\s+(?!contest|competition)',
                r'\bfree\s+(iphone|ipad|macbook|car)',
                r'\bcongratulations\s+you'
            ],
            'urgency_tactics': [
                r'\burgent\s+(action|response)',
                r'\blimited\s+time\s+offer',
                r'\bact\s+now\s+(or|before)'
            ],
            'suspicious_links': [
                r'http://[^\s]+\.(xyz|tk|ml|ga)',
                r'click-here\.',
                r'secure-login\.'
            ]
        }
        
        self.pattern_weights = {
            'financial_scam': 3,
            'prize_scam': 3,
            'urgency_tactics': 2,
            'suspicious_links': 4
        }
    
    def check_patterns(self, text):
        """Check for spam patterns in text"""
        score = 0
        detected_patterns = []
        
        for pattern_type, pattern_list in self.patterns.items():
            for pattern in pattern_list:
                if re.search(pattern, text, re.IGNORECASE):
                    score += self.pattern_weights[pattern_type]
                    detected_patterns.append(pattern_type)
                    break  # Only count each pattern type once
        
        return score, detected_patterns
    
    def classify_email(self, email):
        """Classify email using pattern matching"""
        subject = email.get('subject', '')
        body = email.get('body', '')
        
        full_text = f"{subject} {body}"
        
        spam_score, patterns = self.check_patterns(full_text)
        
        classification = "SPAM" if spam_score >= 5 else "HAM"
        
        return {
            'classification': classification,
            'spam_score': spam_score,
            'detected_patterns': patterns,
            'threshold': 5
        }

# Sample Dataset Generator
def generate_sample_emails(num_samples=50):
    """Generate sample emails for testing"""
    spam_templates = [
        {"subject": "CONGRATULATIONS! You've WON $1,000,000!", "body": "Dear winner, you have been selected to receive $1,000,000 cash prize! Click here to claim now!!!", "label": "spam"},
        {"subject": "Urgent: Your Account Needs Verification", "body": "We detected suspicious activity. Verify your bank account now to avoid suspension.", "label": "spam"},
        {"subject": "Limited Time FREE iPhone Offer", "body": "Get your FREE iPhone now! Limited stock available. Buy now risk-free!", "label": "spam"},
        {"subject": "Investment Opportunity - Guaranteed Profit", "body": "Double your money in 30 days! No risk investment with million dollar returns.", "label": "spam"}
    ]
    
    ham_templates = [
        {"subject": "Meeting Reminder", "body": "Hi, don't forget our meeting tomorrow at 2 PM in conference room B.", "label": "ham"},
        {"subject": "Project Update", "body": "Here's the latest update on the project. Let me know if you have any questions.", "label": "ham"},
        {"subject": "Lunch Tomorrow?", "body": "Are you available for lunch tomorrow? I found a great new restaurant.", "label": "ham"},
        {"subject": "Weekly Report", "body": "Please find attached the weekly performance report for your review.", "label": "ham"}
    ]
    
    emails = []
    
    # Generate spam emails
    for _ in range(num_samples // 2):
        template = random.choice(spam_templates)
        email = {
            'sender': f"noreply{random.randint(100,999)}@promo-offers.com",
            'subject': template['subject'],
            'body': template['body'],
            'label': 'spam'
        }
        emails.append(email)
    
    # Generate ham emails
    for _ in range(num_samples // 2):
        template = random.choice(ham_templates)
        email = {
            'sender': f"colleague{random.randint(1,50)}@company.com",
            'subject': template['subject'],
            'body': template['body'],
            'label': 'ham'
        }
        emails.append(email)
    
    random.shuffle(emails)
    return emails

# Main Testing Function
def test_spam_filters():
    """Test both spam filters and compare performance"""
    print("🚀 SPAM EMAIL FILTERING SYSTEM")
    print("=" * 60)
    
    # Generate sample data
    sample_emails = generate_sample_emails(20)
    
    # Initialize filters
    rule_filter = RuleBasedSpamFilter()
    pattern_filter = PatternBasedSpamFilter()
    
    print(f"📧 Testing with {len(sample_emails)} sample emails...")
    print()
    
    results = []
    
    for i, email in enumerate(sample_emails, 1):
        # Get classifications from both filters
        rule_result = rule_filter.classify_email(email)
        pattern_result = pattern_filter.classify_email(email)
        
        actual_label = email['label'].upper()
        rule_correct = rule_result['classification'] == actual_label
        pattern_correct = pattern_result['classification'] == actual_label
        
        results.append({
            'email_num': i,
            'actual': actual_label,
            'rule_based': rule_result['classification'],
            'pattern_based': pattern_result['classification'],
            'rule_correct': rule_correct,
            'pattern_correct': pattern_correct,
            'rule_score': rule_result['spam_score'],
            'pattern_score': pattern_result['spam_score']
        })
        
        # Display individual results
        print(f"Email {i}: {email['subject'][:30]}...")
        print(f"  Actual: {actual_label}")
        print(f"  Rule-Based: {rule_result['classification']} (Score: {rule_result['spam_score']})")
        print(f"  Pattern-Based: {pattern_result['classification']} (Score: {pattern_result['spam_score']})")
        print(f"  Rule Correct: {'✅' if rule_correct else '❌'}")
        print(f"  Pattern Correct: {'✅' if pattern_correct else '❌'}")
        print("-" * 40)
    
    # Calculate accuracy
    rule_accuracy = sum(1 for r in results if r['rule_correct']) / len(results) * 100
    pattern_accuracy = sum(1 for r in results if r['pattern_correct']) / len(results) * 100
    
    print("\n📊 PERFORMANCE SUMMARY")
    print("=" * 60)
    print(f"Rule-Based Filter Accuracy: {rule_accuracy:.1f}%")
    print(f"Pattern-Based Filter Accuracy: {pattern_accuracy:.1f}%")
    
    # Detailed analysis
    print("\n🔍 DETAILED ANALYSIS")
    print("Rule-Based Filter Features:")
    sample_features = rule_filter.extract_features(sample_emails[0])
    for feature, value in sample_features.items():
        print(f"  {feature}: {value}")
    
    print("\nPattern-Based Filter Patterns:")
    print("  Financial scams, Prize scams, Urgency tactics, Suspicious links")
    
    return results, rule_accuracy, pattern_accuracy

# Interactive Testing
def test_custom_email():
    """Test a custom email with both filters"""
    print("\n🎯 TEST CUSTOM EMAIL")
    print("=" * 40)
    
    rule_filter = RuleBasedSpamFilter()
    pattern_filter = PatternBasedSpamFilter()
    
    while True:
        print("\nEnter email details (or 'quit' to exit):")
        subject = input("Subject: ")
        if subject.lower() == 'quit':
            break
        body = input("Body: ")
        sender = input("Sender (optional): ") or "test@example.com"
        
        email = {'subject': subject, 'body': body, 'sender': sender}
        
        rule_result = rule_filter.classify_email(email)
        pattern_result = pattern_filter.classify_email(email)
        
        print(f"\n📨 Email Analysis:")
        print(f"Rule-Based: {rule_result['classification']} (Score: {rule_result['spam_score']})")
        print(f"Pattern-Based: {pattern_result['classification']} (Score: {pattern_result['spam_score']})")
        
        if rule_result['classification'] == 'SPAM':
            print("🚨 Rule-Based detected SPAM features:")
            for feature, value in rule_result['features'].items():
                if value > 0:
                    print(f"  - {feature}: {value}")
        
        if pattern_result['detected_patterns']:
            print("🚨 Pattern-Based detected patterns:")
            for pattern in pattern_result['detected_patterns']:
                print(f"  - {pattern}")

# Run the complete system
if __name__ == "__main__":
    # Test with sample data
    results, rule_acc, pattern_acc = test_spam_filters()
    
    # Test custom emails
    test_custom_email()
    
    print("\n🎉 RULE-BASED SPAM FILTERING COMPLETE!")
    print("💡 This demonstrates two different rule-based AI approaches:")
    print("   1. Weighted Feature Analysis")
    print("   2. Pattern Matching")
    print("📚 Perfect for your cybersecurity research paper!")