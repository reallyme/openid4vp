---------------------------- MODULE VerifierSessionStore ----------------------------
\* SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals

CONSTANTS Sessions, Workers, Browsers, InitiatingBrowser, MaxReservations

\* The checked configuration includes one immediate session and separate
\* initiating browsers for two follow-back sessions.
ModelInitiatingBrowser ==
    [s \in {"firstFollowBack", "secondFollowBack"} |->
        IF s = "firstFollowBack" THEN "firstBrowser" ELSE "secondBrowser"]

\* Sessions with no entry in InitiatingBrowser publish their result at commit.
ASSUME /\ Sessions # {} /\ Workers # {} /\ Browsers # {}
       /\ MaxReservations \in Nat \ {0}
       /\ \E followBackSessions \in SUBSET Sessions :
            InitiatingBrowser \in [followBackSessions -> Browsers]

NoValue == "none"
NoReceipt == <<NoValue, NoValue>>
NoReservation == <<NoValue, 0>>
ASSUME NoValue \notin (Sessions \cup Workers \cup Browsers)

Phases == {"live", "reserved", "pending", "available"}
Leases == Sessions \X (1..MaxReservations)
Receipts == Sessions \X Workers

VARIABLES rows, openWindows
vars == <<rows, openWindows>>

Init ==
    /\ rows = [s \in Sessions |->
        [ phase |-> "live",
          issued |-> {},
          active |-> NoReservation,
          lastUsed |-> NoReservation,
          receipt |-> NoReceipt,
          commits |-> 0,
          redeemedBy |-> NoValue,
          redemptions |-> 0 ]]
    /\ openWindows = DOMAIN InitiatingBrowser

\* The tuple abstracts the session key and a fresh opaque lease ID.
\* Issued leases remain available to workers after release so later operations
\* can supply stale handles. The bound limits new leases, never their reuse.
Reserve(s) ==
    /\ rows[s].phase = "live"
    /\ \E lease \in ({s} \X (1..MaxReservations)) \ rows[s].issued :
        rows' = [rows EXCEPT ![s].phase = "reserved",
                             ![s].issued = @ \cup {lease},
                             ![s].active = lease]
    /\ UNCHANGED openWindows

HoldsReservation(s, lease) ==
    /\ rows[s].phase = "reserved"
    /\ rows[s].active = lease

Release(s, lease) ==
    /\ HoldsReservation(s, lease)
    /\ rows' = [rows EXCEPT
        ![s].phase = "live",
        ![s].active = NoReservation,
        ![s].lastUsed = lease]
    /\ UNCHANGED openWindows

\* A receipt is modeled as successful validation of a response for one session
\* by one worker. The store receives it from the runtime; evaluating the
\* presentation and authenticating the receipt are outside this contract.
Commit(s, lease, receipt) ==
    /\ HoldsReservation(s, lease)
    /\ receipt[1] = s
    /\ rows' = [rows EXCEPT
        ![s].phase = IF s \in DOMAIN InitiatingBrowser
                    THEN "pending" ELSE "available",
        ![s].active = NoReservation,
        ![s].lastUsed = lease,
        ![s].receipt = receipt,
        ![s].commits = @ + 1]
    /\ UNCHANGED openWindows

\* A failed commit leaves no durable write. The runtime may subsequently
\* release the reservation and reserve with a different lease.
CommitError(s, lease, receipt) ==
    /\ HoldsReservation(s, lease)
    /\ receipt[1] = s
    /\ UNCHANGED vars

\* A response code is modeled by the unique session it indexes. Browser values
\* range over all candidates, even when an unintended browser knows the code.
Redeem(code, browser) ==
    /\ rows[code].phase = "pending"
    /\ code \in openWindows
    /\ InitiatingBrowser[code] = browser
    /\ rows' = [rows EXCEPT
        ![code].phase = "available",
        ![code].redeemedBy = browser,
        ![code].redemptions = @ + 1]
    /\ UNCHANGED openWindows

\* Closing a window abstracts the first instant at which the adapter considers
\* follow-back expired. The open window can close before or after commit.
Expire(s) ==
    /\ s \in openWindows
    /\ openWindows' = openWindows \ {s}
    /\ UNCHANGED rows

IssuedReservations == UNION {rows[s].issued : s \in Sessions}

Next ==
    \/ \E s \in Sessions : Reserve(s)
    \/ \E s \in Sessions, lease \in IssuedReservations : Release(s, lease)
    \/ \E s \in Sessions, lease \in IssuedReservations, receipt \in Receipts :
        Commit(s, lease, receipt) \/ CommitError(s, lease, receipt)
    \/ \E code \in Sessions, browser \in Browsers : Redeem(code, browser)
    \/ \E s \in Sessions : Expire(s)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ rows \in [Sessions ->
        [ phase : Phases,
          issued : SUBSET Leases,
          active : Leases \cup {NoReservation},
          lastUsed : Leases \cup {NoReservation},
          receipt : Receipts \cup {NoReceipt},
          commits : Nat,
          redeemedBy : Browsers \cup {NoValue},
          redemptions : Nat ]]
    /\ openWindows \subseteq DOMAIN InitiatingBrowser

ActiveLeaseMatchesPhase ==
    \A s \in Sessions :
        IF rows[s].phase = "reserved"
        THEN rows[s].active \in rows[s].issued
        ELSE rows[s].active = NoReservation

AtMostOneCommit ==
    \A s \in Sessions : rows[s].commits <= 1

CommittedResultMatchesSession ==
    \A s \in Sessions :
        IF rows[s].phase \in {"pending", "available"}
        THEN /\ rows[s].commits = 1
             /\ rows[s].receipt \in {s} \X Workers
        ELSE /\ rows[s].commits = 0
             /\ rows[s].receipt = NoReceipt

AtMostOneRedemption ==
    \A s \in Sessions : rows[s].redemptions <= 1

\* Listing a row as available models exposing it through any result lookup.
FollowBackGatesVisibility ==
    \A s \in DOMAIN InitiatingBrowser :
        (rows[s].phase = "available") <=> (rows[s].redemptions = 1)

ImmediateCommitPublishesResult ==
    \A s \in Sessions \ DOMAIN InitiatingBrowser :
        rows[s].commits = 1 => rows[s].phase = "available"

RedemptionMatchesBrowser ==
    \A s \in Sessions :
        IF rows[s].redemptions = 0
        THEN rows[s].redeemedBy = NoValue
        ELSE /\ s \in DOMAIN InitiatingBrowser
             /\ rows[s].redeemedBy = InitiatingBrowser[s]

CurrentLeaseRequired ==
    [] [\A s \in Sessions :
        (rows'[s].commits > rows[s].commits
         \/ (rows[s].phase = "reserved" /\ rows'[s].phase = "live")) =>
            /\ rows[s].phase = "reserved"
            /\ rows'[s].lastUsed = rows[s].active]_vars

IssuedLeasesAreRetained ==
    [] [\A s \in Sessions : rows[s].issued \subseteq rows'[s].issued]_vars

ReservationRequiresFreshLease ==
    [] [\A s \in Sessions :
        (rows[s].phase = "live" /\ rows'[s].phase = "reserved") =>
            rows'[s].active \notin rows[s].issued]_vars

ExpiredWindowBlocksRedemption ==
    [] [\A s \in Sessions :
        rows'[s].redemptions > rows[s].redemptions => s \in openWindows]_vars

CommittedResultIsImmutable ==
    [] [\A s \in Sessions :
        rows[s].commits = 1 =>
            /\ rows'[s].receipt = rows[s].receipt
            /\ rows'[s].commits = 1]_vars

ExpirationsArePermanent ==
    [] [openWindows' \subseteq openWindows]_vars

=============================================================================
