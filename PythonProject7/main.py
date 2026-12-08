import hashlib

messages = ["MERHABA", "MERHABa"]

for message in messages:
    digest = hashlib.sha256(
        message.encode()
    ).hexdigest()

    print(message)
    print(digest)