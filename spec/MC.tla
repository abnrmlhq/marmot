---- MODULE MC ----
EXTENDS Marmot

CONSTANTS a, b, c, d

Symmetric(pairs) == pairs \cup {<<p[2], p[1]>> : p \in pairs}

Line == Symmetric({<<a, b>>, <<b, c>>})

Line4 == Symmetric({<<a, b>>, <<b, c>>, <<c, d>>})

Ring4 == Symmetric({<<a, b>>, <<b, c>>, <<c, d>>, <<d, a>>})

WithoutFairness == Init /\ [][Next]_vars

====
