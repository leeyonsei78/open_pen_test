"""Two-machine split deployment of the synthetic mock lab.

The defender machine runs the gateway (defender gate + loopback mock bank +
local defender LLM). The attacker machine runs the attack driver. The only
network path between them is one TCP port on one private IP, opened only for
one peer IP. Loopback remains the default everywhere: nothing here changes the
single-machine runner or its results.
"""
