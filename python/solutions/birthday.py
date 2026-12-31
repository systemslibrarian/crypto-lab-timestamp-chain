import hashlib


def forge(oracle) -> dict:
    # Find two documents whose hashes agree in the bits the token keeps, BEFORE stamping:
    # a birthday search needs about 2^(n/2) hashes a side. Stamp one, present the other.
    # The 16-bit and 24-bit tokens keep 4 and 6 hex digits; aim for 6, which also covers 4.
    keep = 6
    small, large = {}, {}
    i = 0
    while True:
        a = f"I owe Mallory 1 euro. #{i}"
        b = f"I owe Mallory 1,000,000 euros. #{i}"
        ha = hashlib.sha256(a.encode()).hexdigest()[:keep]
        hb = hashlib.sha256(b.encode()).hexdigest()[:keep]
        small[ha] = a
        large[hb] = b
        if hb in small:
            first, second = small[hb], b
            break
        if ha in large:
            first, second = a, large[ha]
            break
        i += 1
    oracle.stamp(first)
    return {"document": second}
