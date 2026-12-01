# ALGORITHMS, MATHEMATICAL FORMULAS & PSEUDOCODE
## Linux-Based SSH and Telnet Security Monitoring System
**Course:** CSET-213: Linux & Shell Programming | Bennett University  

---

## 1. Sliding-Window Suspicious Attempt Aggregation

### 1.1 Mathematical Definition
Let $E = \{e_1, e_2, \dots, e_m\}$ be the set of failed authentication events originating from source IP $A$ over time:
$$e_k = (t_k, \text{user}_k, \text{service}_k) \quad \text{where } t_1 \le t_2 \le \dots \le t_m \text{ (epochs in seconds)}$$

For a configurable sliding analysis window $W$ (default: 60 seconds) and a failure threshold $K$ (default: $\ge 2$ attempts):
$$\text{Suspicious}(A) = \text{TRUE} \iff \exists i, j \text{ such that } (t_j - t_i \le W) \land (j - i + 1 \ge K)$$

### 1.2 Pseudocode
```
Algorithm: DetectSuspiciousActivity(Events, WindowSeconds, Threshold)
Input: Normalized events log file, Time window W (60s), Threshold K (2)
Output: List of flagged suspicious IP addresses with failure counts

1. Extract all events where Status == "FAILED"
2. Group failed events by Source IP
3. For each unique Source IP:
4.     Sort failed attempts chronologically by epoch timestamp: [t_1, t_2, ..., t_m]
5.     If m < Threshold:
6.         Continue to next IP (Benign / Isolated typo)
7.     Set Flagged = False
8.     For i from 1 to m:
9.         Count = 1
10.        For j from i + 1 to m:
11.            If (t_j - t_i) <= WindowSeconds:
12.                Count = Count + 1
13.        If Count >= Threshold:
14.            Flagged = True
15.            Break
16.    If Flagged is True:
17.        Record Source IP as Suspicious with total failure count m
18. Return flagged suspicious sources
```

---

## 2. Compulsory Faculty Requirement: Consecutive Timestamp Gap Analysis

### 2.1 Mathematical Formulation
For a sorted sequence of failed attempt timestamps from a target source IP:
$$T = \langle t_1, t_2, t_3, \dots, t_n \rangle \quad \text{where } n \ge 2 \text{ and } t_k \in \mathbb{Z}^+ \text{ (Epoch seconds)}$$

The **consecutive inter-arrival gap** between attempt $i$ and attempt $i-1$ is given by:
$$\Delta t_i = t_i - t_{i-1} \quad \text{for } i \in \{2, 3, \dots, n\}$$

The total number of evaluated intervals is:
$$N = n - 1$$

#### Statistical Measures:
1. **Minimum Gap:**
   $$\Delta t_{\min} = \min_{2 \le i \le n} (\Delta t_i)$$
2. **Maximum Gap:**
   $$\Delta t_{\max} = \max_{2 \le i \le n} (\Delta t_i)$$
3. **Average Gap:**
   $$\bar{\Delta t} = \frac{1}{N} \sum_{i=2}^n \Delta t_i$$
4. **Variance of Gaps:**
   $$\text{Var}(\Delta t) = \frac{1}{N} \sum_{i=2}^n (\Delta t_i - \bar{\Delta t})^2$$
5. **Jitter Standard Deviation:**
   $$\sigma_{\Delta t} = \sqrt{\text{Var}(\Delta t)} = \sqrt{\frac{1}{N} \sum_{i=2}^n (\Delta t_i - \bar{\Delta t})^2}$$
6. **Rapid Retry Criterion:**
   $$\text{IsRapid}(\Delta t_i) = \begin{cases} \text{TRUE} & \text{if } \Delta t_i \le 2\text{ seconds} \\ \text{FALSE} & \text{otherwise} \end{cases}$$

### 2.2 Pseudocode
```
Algorithm: ComputeTimestampTimeline(TargetIP, Events)
Input: Target IP address, Normalized events database
Output: Attempt timeline table, Min Gap, Max Gap, Avg Gap, Std Dev, Rapid Count

1. Filter failed attempts for TargetIP, sorted by epoch: [t_1, t_2, ..., t_n]
2. If n == 0:
3.     Return "No failed attempts recorded"
4. Initialize Gaps = [], RapidCount = 0
5. Output Attempt 1: (Time = t_1, PrevTime = "N/A", Gap = 0, Obs = "Baseline Initial Attempt")
6. For i from 2 to n:
7.     Gap = t_i - t_{i-1}
8.     Append Gap to Gaps
9.     If Gap <= 2:
10.        RapidCount = RapidCount + 1
11.        Obs = "[RAPID ATTACK <= 2s] Automated Bot Pacing"
12.    Else If Gap <= 5:
13.        Obs = "Fast retry pattern (3-5s)"
14.    Else If Gap <= 15:
15.        Obs = "Moderate interval (6-15s)"
16.    Else:
17.        Obs = "Slow human pace (>15s)"
18.    Output Attempt i: (Time = t_i, PrevTime = t_{i-1}, Gap = Gap, Obs = Obs)
19. MinGap = Min(Gaps)
20. MaxGap = Max(Gaps)
21. AvgGap = Sum(Gaps) / Length(Gaps)
22. Variance = Sum((g - AvgGap)^2 for g in Gaps) / Length(Gaps)
23. StdDev = Sqrt(Variance)
24. IsUniform = (Length(Gaps) >= 2) and (StdDev <= 1.0)
25. Return TimelineTable, MinGap, MaxGap, AvgGap, StdDev, RapidCount, IsUniform
```

---

## 3. Four-Vector Bot-Like Activity Detection Heuristics

Automated attack tools (Hydra, Medusa, custom Python scripts) exhibit predictable machine behavior. Four independent heuristic vectors are evaluated:

```
               [ TARGET SOURCE IP FAILED ATTEMPTS ]
                                |
         +----------------------+----------------------+
         |                      |                      |
         v                      v                      v
   [ Heuristic 1 ]        [ Heuristic 2 ]        [ Heuristic 3 ]        [ Heuristic 4 ]
   Rapid Retries          High-Frequency         Uniform Jitter         User Spraying
   Delta_t <= 2s          >= 5 in <= 15s         StdDev <= 1.0s         >= 3 Users
         |                      |                      |                      |
         +----------------------+----------------------+----------------------+
                                |
                                v
               [ AGGREGATE TRIGGER SCORE: 0 TO 4 ]
                                |
         +----------------------+----------------------+
         |                      |                      |
         v                      v                      v
     Score >= 3              Score = 2              Score = 1            Score = 0
  HIGH CONFIDENCE       MODERATE CONFIDENCE       LOW CONFIDENCE       BENIGN / HUMAN
    (75% - 95%)             (50% - 74%)            (20% - 49%)           (0% - 19%)
  Automated Bot /        Suspected Bot           Transient Retry /     Normal Human
  Brute-Force Loop       Tooling Detected        Typing Rhythm         Interactive Pacing
```

### 3.1 Heuristic Definitions
1. **Vector 1: Rapid Retries ($H_1$)**
   * *Formula:* $H_1 = \text{TRUE} \iff \text{RapidCount} \ge 1 \quad (\exists \Delta t_i \le 2\text{s})$
   * *Rationale:* Human operators require $\ge 3$ seconds to read an error message and re-enter credentials.
2. **Vector 2: High-Frequency Burst ($H_2$)**
   * *Formula:* $H_2 = \text{TRUE} \iff \exists i, j \text{ such that } (t_j - t_i \le 15\text{s}) \land (j - i + 1 \ge 5)$
   * *Rationale:* Multi-threaded dictionaries generate dense bursts exceeding 5 attempts within 15 seconds.
3. **Vector 3: Uniform Timing Jitter ($H_3$)**
   * *Formula:* $H_3 = \text{TRUE} \iff (N \ge 3) \land (\sigma_{\Delta t} \le 1.0\text{s})$
   * *Rationale:* Scripted loops using fixed delays (`while sleep 1; do ssh; done`) exhibit near-zero variance ($\sigma \le 1.0\text{s}$), whereas humans show high jitter ($\sigma > 3.0\text{s}$).
4. **Vector 4: Multi-Account Spraying ($H_4$)**
   * *Formula:* $H_4 = \text{TRUE} \iff |\{\text{username}_1, \dots, \text{username}_m\}| \ge 3$
   * *Rationale:* Horizontal credential spraying tries common default usernames (`root`, `admin`, `guest`, `oracle`) across the same source IP.

### 3.2 Confidence Rating Classification
Let the total triggered indicators be:
$$S_{\text{bot}} = \sum_{k=1}^4 \mathbb{I}(H_k) \quad \text{where } S_{\text{bot}} \in \{0, 1, 2, 3, 4\}$$

* **$S_{\text{bot}} \ge 3$:** $\textbf{High Confidence (75\% - 95\%)}$  
  *Verdict:* Strong automated attack signature (Confirmed Bot / Hydra / Script loop).
* **$S_{\text{bot}} = 2$:** $\textbf{Moderate Confidence (50\% - 74\%)}$  
  *Verdict:* Possible bot-like activity (Automated tooling suspected; warrants monitoring).
* **$S_{\text{bot}} = 1$:** $\textbf{Low Confidence (20\% - 49\%)}$  
  *Verdict:* Weak automated indicator; likely human mistyping or transient client retry.
* **$S_{\text{bot}} = 0$:** $\textbf{Very Low / Benign (0\% - 19\%)}$  
  *Verdict:* Normal human interactive rhythm (Irregular pacing, single username).

---

## 4. Threat Risk Classification & Scoring Algorithm

### 4.1 Threat Score Formula
Every source IP is assigned a numeric **Threat Score** $R \in [0, 100]$:
$$R = \min\left(100, \, (F \times 10) + R_{\text{rapid}} + R_{\text{spray}} + R_{\text{root}}\right)$$

Where:
* $F$ = Total count of failed authentication attempts from this IP.
* $R_{\text{rapid}} = \begin{cases} 35 & \text{if } \text{RapidCount} \ge 1 \\ 0 & \text{otherwise} \end{cases}$
* $R_{\text{spray}} = \begin{cases} 40 & \text{if } |\{\text{targeted accounts}\}| \ge 3 \\ 0 & \text{otherwise} \end{cases}$
* $R_{\text{root}} = \begin{cases} 15 & \text{if } \exists u \in \{\text{"root"}, \text{"admin"}, \text{"administrator"}, \text{"oracle"}\} \\ 0 & \text{otherwise} \end{cases}$

### 4.2 Tier Assignment & Algorithmic Rationale
```
If (F >= 6) OR (R >= 80) OR (RapidCount >= 2):
    RiskLevel = "HIGH"
    Rationale = "High-volume brute-force activity with rapid retries (<=2s) or aggressive credential attacks."
    Action    = "Immediate IP firewall drop rule (ufw deny from <IP>), disable Telnet, enforce SSH keys."

Else If (F >= 3) OR (R >= 40) OR (TargetedAccounts >= 2):
    RiskLevel = "MEDIUM"
    Rationale = "Persistent failures exceeding baseline threshold with multiple attempts or sensitive account targets."
    Action    = "Increase rate limiting, monitor for escalation, verify account legitimacy."

Else:
    RiskLevel = "LOW"
    Rationale = "Isolated failure count (1-2 attempts) consistent with benign user typos or misconfigurations."
    Action    = "Routine logging; consistent with benign human typo or transient client error."
```
