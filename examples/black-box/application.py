import os


if __name__ == "__main__":
    new_route = os.environ.get("CHECKOUT_ROUTE") == "automatic"
    new_policy = os.environ.get("CHECKOUT_POLICY") == "enforce"
    print("declined" if new_route and new_policy else "approved")
