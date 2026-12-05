# oct

* Category: Crypto
* Score: 180/500
* Solves: 84

## Description

A challenge for October!

## Overview

This is challenge about octonions, where you need to recovery the octonion from a truncated representation first then decompose it into words.

Denote the octonion generators as $g_i$ and the words as $w_i \in [0, l)$, first compute $\tilde{x}$ as blocks of octonions $u_i$:

$$
\tilde{x}=u_0 u_6 u_{12} \cdots
$$

And each block $u_i$ is a product of 6 octonions:

$$
l=g_5(g_4(g_3(g_2(g_1 g_0)))) \\
u=((((l g_2)g_3)g_4)g_5)
$$

The $x$ is $\tilde{x}$ normlized by dividing its gcd of all components, and the published $v$ is a truncated $x$:

$$
v \equiv x \cdot x_p^{-1} \pmod{q}
$$

where $q=2^{16384}$ and $x_p$ is the first invertible number in $x$.

## Solution

### Recovering $x$

Since $x \equiv v x_p \pmod{q}$ for some $x_p$ and $x$ is relatively small compared to $q$, the first idea is to use LLL to find it. But it does not work cause it is not sufficiently small, so we need some more information for it.

Note that the words random selected always contains all the $l=1024$ generators at least once, plus $n-l=20$ additional randomly chosen generators. Since octonion preserve norm's associativity, we know some $P$ divides $\tilde{x}$ (unnormalized $x$):

$$
P=\prod_{i=0}^{l-1} |g_i|
$$

But this does not work for $x$, but we can just run the generation process of $x$ many times and take its gcd as a common divisor $D$ for almost all random $x$.

Now that we know $|x| = x^T x \equiv 0 \pmod{D}$, just expand the norm into a quadratic equation and linearize it and LLL to find $x$.

### Unpeeling octonion

Now we have to decompose the octonion $x$ into the words $w_i$. Since $x=u_0 u_6 u_{12} \cdots$, it is easier to see it as a unpeeling process block by block from the right side. We use $y$ to denote the current product of octonion blocks $u_i$ that we need to decompose. Initially set $y=x$, and once you find a block $u_i$ just cancel it out from the right than set it to $y$ than repeat.

#### Find $g_2,g_3,g_4,g_5$

Some important fact about octonion needed here:

* $(b \cdot a) \cdot \bar{a} = |a| b$
* $(a(bc))a=(ab)(ca)$ ([Moufang Identity](https://en.wikipedia.org/wiki/Moufang_loop))

Consider the right side of the right most block: $u_i=((((l g_2)g_3)g_4)g_5)$, if we multiply the correct conjugate $\bar{g_i}$ then its norm would be divisible by $|g_i|$. This also works for $x$ if you remove small primes like $2,3,5,7$ from the norm. Allowing us to find some candidates of $g_2,g_3,g_4,g_5$ of the right most block $u_i$.

But you have to remember that $y=X \cdot u_i$ for some $X$, and octonion lacks associativity so you can't just move the conjucation multipication into $u_i$. The trick is to use the Moufang Identity listed above to compute $(\bar{g_i} y) \bar{g_i} = (\bar{g_i} X) (u_i \bar{g_i})$ (sandwich by $\bar{g_i}$) so we can use the $g_i$ guessing above.

Finally we get $g_2,g_3,g_4,g_5$ and a temporary $y'=(\bar{g_2}(\bar{g_3}(\bar{g_4}(\bar{g_5} X)))) \cdot (g_5(g_4(g_3(g_2(g_1 g_0)))))$ after removing the norms after sandwitching $y$.

#### Find $g_0$

Here we need another fact about octonion:

* $(xa,b)=(a,\bar{x}b)$
* $(ax,b)=(a,b\bar{x})$

where $(\cdot,\cdot)$ denote dot-product by treating octonion as an 8-dimension vector.

Denote $y'=X' \cdot (g_5(g_4(g_3(g_2(g_1 g_0)))))$, then compute its dot product with some $t$:

$$
(y',t)=(X' \cdot (g_5(g_4(g_3(g_2(g_1 g_0))))), t) = (X', t \cdot (((((\bar{g_0} \bar{g_1})\bar{g_2})\bar{g_3})\bar{g_4})\bar{g_5}))
$$

So if we let $t=\bar{g_5}(\bar{g_4}(\bar{g_3}(\bar{g_2} g_0)))$, then use the Moufang Identity again then the $g_0$ and $\bar{g_0}$ would meet in the middle, causing the entire octonion to be divisible by $|g_0|$, making it easy to check whether a $g_0$ candidate is correct or not.

To make it faster, just move the $g_2,g_3,g_4,g_5$ to the left so the $g_0$ candidate check is just a simple dot product check:

$$
(g_2(g_3(g_4(g_5 y'))),g_0) \equiv 0 \pmod{|g_0|}
$$

#### Find $g_1$

Instead of continuing the use of $y'$ (sandwitched using $\bar{g_5},\bar{g_4},\bar{g_3},\bar{g_2}$), it is easier to use the $y$ instead.

Consider its dot product with some $t$: $(y,t)=(X \cdot u_i, t)=(X, t \cdot \bar{u_i})$, and if $t=u_i$ then the dot product is divisible by $|u_i|$.

Remember that $u$ is defined by:

$$
l=g_5(g_4(g_3(g_2(g_1 g_0)))) \\
u=((((l g_2)g_3)g_4)g_5)
$$

Let move the some part to the left:

$$
(y,u_i) \rightarrow ((((y\bar{g_5})\bar{g_4})\bar{g_3})\bar{g_2},l)=(y',l)
$$

Then move more:

$$
(y'l) \rightarrow (\bar{g_2}(\bar{g_3}(\bar{g_4}(\bar{g_5}y'))),g_1g_0)=(y'',g_1g_0)
$$

Then finally move $g_0$:

$$
(y'',g_1g_0) \rightarrow (y''\bar{g_0},g_1)=(y''',g_1)
$$

So we get the identity $(y''',g_1) \equiv 0 \pmod{|u_i|}$, which is a simple dot product check for $g_1$ candidates.

#### Repeat until fully recovered the words

Once we found $g_0,g_1,\cdots,g_5$, compute $u_i$ using the same method in the generation process and set $y \leftarrow \gcd(y \cdot \bar{u_i})$ and continue to unpeel the next block till done.

See [solve.py](./solve.py) for the solver.
