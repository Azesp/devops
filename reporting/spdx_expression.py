import re

def permitted(expression, allowed):
    if not isinstance(expression, str):
        return False
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+-]+|\S", expression)
    pos = 0
    def atom():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("Missing operand")
        token = tokens[pos]
        pos += 1
        if token == "(":
            value = either()
            if pos >= len(tokens) or tokens[pos] != ")":
                raise ValueError("Missing closing parenthesis")
            pos += 1
            return value
        if token in ("AND", "OR", "WITH", ")") or not re.fullmatch(r"[A-Za-z0-9.+-]+", token):
            raise ValueError("Invalid operand")
        return token in allowed
    def both():
        nonlocal pos
        value = atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = atom()
            value = value and rhs
        return value
    def either():
        nonlocal pos
        value = both()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = both()
            value = value or rhs
        return value
    try:
        value = either()
        return pos == len(tokens) and value
    except (ValueError, RecursionError):
        return False
