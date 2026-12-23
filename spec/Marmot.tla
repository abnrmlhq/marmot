---- MODULE Marmot ----
EXTENDS Naturals, FiniteSets

CONSTANTS Hosts, Links, MaxSeq, Mallory, Admin, Revocable, CheckSignatures

ASSUME /\ Links \subseteq Hosts \X Hosts
       /\ \A l \in Links : <<l[2], l[1]>> \in Links /\ l[1] # l[2]
       /\ MaxSeq \in Nat
       /\ Mallory \subseteq Hosts
       /\ Admin \in Hosts \ Mallory
       /\ Revocable \subseteq Hosts \ {Admin}
       /\ CheckSignatures \in BOOLEAN

VARIABLES issued, held, banned, knows

vars == <<issued, held, banned, knows>>

Seqs == 0..(MaxSeq + 1)

Max(x, y) == IF x > y THEN x ELSE y

Trusts(h, n) == n \notin knows[h] /\ h \notin knows[h]

TypeOK == /\ issued \in [Hosts -> 0..MaxSeq]
          /\ held \in [Hosts -> [Hosts -> Seqs]]
          /\ banned \subseteq Revocable
          /\ knows \in [Hosts -> SUBSET Revocable]

Init == /\ issued = [h \in Hosts |-> 0]
        /\ held = [h \in Hosts |-> [o \in Hosts |-> 0]]
        /\ banned = {}
        /\ knows = [h \in Hosts |-> {}]

Publish(h) ==
    /\ issued[h] < MaxSeq
    /\ issued' = [issued EXCEPT ![h] = @ + 1]
    /\ held' = [held EXCEPT ![h][h] = issued[h] + 1]
    /\ UNCHANGED <<banned, knows>>

Sync(h, n) ==
    /\ <<h, n>> \in Links
    /\ Trusts(h, n)
    /\ Trusts(n, h)
    /\ LET learned == knows[h] \cup knows[n]
       IN /\ knows' = [knows EXCEPT ![h] = learned]
          /\ held' = [held EXCEPT ![h] =
                [o \in Hosts |->
                    IF o = h THEN held[h][h]
                    ELSE IF o \in learned THEN 0
                    ELSE Max(held[h][o], held[n][o])]]
    /\ UNCHANGED <<issued, banned>>

Revoke(r) ==
    /\ r \in Revocable \ banned
    /\ banned' = banned \cup {r}
    /\ knows' = [knows EXCEPT ![Admin] = @ \cup {r}]
    /\ held' = [held EXCEPT ![Admin][r] = 0]
    /\ UNCHANGED issued

ForgeRecord(a, n, o, s) ==
    /\ ~CheckSignatures
    /\ a \in Mallory
    /\ <<a, n>> \in Links
    /\ Trusts(n, a)
    /\ o \notin {a, n}
    /\ o \notin knows[n]
    /\ s > held[n][o]
    /\ held' = [held EXCEPT ![n][o] = s]
    /\ UNCHANGED <<issued, banned, knows>>

ForgeRevocation(a, n, r) ==
    /\ ~CheckSignatures
    /\ a \in Mallory
    /\ <<a, n>> \in Links
    /\ Trusts(n, a)
    /\ r \in Revocable \ (knows[n] \cup {n})
    /\ knows' = [knows EXCEPT ![n] = @ \cup {r}]
    /\ held' = [held EXCEPT ![n][r] = 0]
    /\ UNCHANGED <<issued, banned>>

Next ==
    \/ \E h \in Hosts : Publish(h)
    \/ \E h, n \in Hosts : Sync(h, n)
    \/ \E r \in Hosts : Revoke(r)
    \/ \E a, n, o \in Hosts : \E s \in Seqs : ForgeRecord(a, n, o, s)
    \/ \E a, n, r \in Hosts : ForgeRevocation(a, n, r)

Fairness == \A h, n \in Hosts : WF_vars(Sync(h, n))

Spec == Init /\ [][Next]_vars /\ Fairness

Members == Hosts \ banned

NoForgery == \A h, o \in Hosts : held[h][o] <= issued[o]

OnlyRootBans == \A h \in Hosts : knows[h] \subseteq banned

BannedAreDropped == \A h \in Hosts : \A o \in knows[h] \ {h} : held[h][o] = 0

Converged ==
    \A h \in Members :
        /\ knows[h] = banned
        /\ \A o \in Members : held[h][o] = issued[o]

Convergence == <>[]Converged

NeverRollsBack ==
    [][\A h, o \in Hosts : held'[h][o] >= held[h][o] \/ o \in knows'[h]]_vars

====
