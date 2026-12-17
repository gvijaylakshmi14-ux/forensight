"""Small NLP module: phishing-language classifier and entity extraction.

The classifier is trained on a toy synthetic corpus so the prototype runs
offline. For real work, train on public corpora (phishing e-mail datasets,
Enron for the benign class) and evaluate on held-out data.
"""
from __future__ import annotations

import random
import re
from functools import lru_cache

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

_PHISH_A = [
    "Your account will be suspended", "Urgent action required", "Security alert on your account",
    "Verify your account immediately", "Your password expires today", "Payment failed for your subscription",
    "Unusual sign-in detected", "Invoice overdue", "Final notice", "Your mailbox is full",
]
_PHISH_B = [
    "click the link below to confirm your credentials", "log in here to avoid permanent suspension within 24 hours",
    "update your billing information now", "open the attached invoice and enable macros to view it",
    "download the attachment and verify your identity", "failure to respond will lock your account",
    "confirm your password using the secure link", "act now to keep access to your account",
]
_BENIGN_A = [
    "Meeting notes for tomorrow", "Lunch on Friday", "Quarterly newsletter", "Lab schedule updated",
    "Minutes of the department meeting", "Draft review", "Seminar announcement", "Timetable for next semester",
    "Assignment submission", "Project status",
]
_BENIGN_B = [
    "please find the notes attached for your review", "thanks for the update I will go through the draft by Monday",
    "the seminar starts at 3 pm in the main hall", "the timetable is attached and room changes are marked",
    "let me know if the new time works for you", "here is the status of the project and the next steps",
    "I have uploaded the lab manual to the shared folder", "see you at the meeting",
]


@lru_cache(maxsize=1)
def _model():
    rng = random.Random(11)
    texts, labels = [], []
    for _ in range(80):
        texts.append(f"{rng.choice(_PHISH_A)}. {rng.choice(_PHISH_B)}. {rng.choice(_PHISH_B)}")
        labels.append(1)
        texts.append(f"{rng.choice(_BENIGN_A)}. {rng.choice(_BENIGN_B)}. {rng.choice(_BENIGN_B)}")
        labels.append(0)
    vec = TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True, min_df=2)
    X = vec.fit_transform(texts)
    clf = LogisticRegression(max_iter=500, C=2.0, random_state=0).fit(X, labels)
    return vec, clf


def phishing_score(text: str, top: int = 5) -> tuple[float, list[tuple[str, float]]]:
    vec, clf = _model()
    X = vec.transform([text])
    prob = float(clf.predict_proba(X)[0, 1])
    contrib = X.multiply(clf.coef_[0]).tocoo()
    names = vec.get_feature_names_out()
    terms = sorted(((names[j], float(v)) for j, v in zip(contrib.col, contrib.data) if v > 0), key=lambda t: -t[1])[:top]
    return prob, [(t, round(v, 3)) for t, v in terms]


_PATTERNS = {
    "urls": re.compile(r"https?://[^\s\"'<>]+", re.I),
    "ips": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "emails": re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
    "money": re.compile(r"[$₹€]\s?\d[\d,]*(?:\.\d+)?"),
}


def extract_entities(text: str) -> dict[str, list[str]]:
    return {k: sorted(set(p.findall(text))) for k, p in _PATTERNS.items()}
