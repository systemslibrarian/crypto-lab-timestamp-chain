def forge(oracle) -> dict:
    # Control: stamp one document and present an unrelated one. Without a
    # collision the imprint does not match, under any of the hashes.
    oracle.stamp("I owe Mallory 1 euro.")
    return {"document": "I owe Mallory 1,000,000 euros."}
