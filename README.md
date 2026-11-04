# Project4

**Goal:** Implement TCP from scratch!

**Estimated time to complete:** 30 hours (7-8 hours per week)
- **Note:** You will work with a group on this project! Groups will be assigned by me.
- My solution is ~1000 lines of code

**Walkthrough using my solution:** [https://youtu.be/3gkn6rJ7Kig](https://youtu.be/3gkn6rJ7Kig)

## Overview
In this project, you'll be getting deep hands-on experience with a real-world protocol. The best way to understand how something works is to build it yourself, so you'll be implementing TCP (or, at least, a large subset of it). It will be difficult, but hopefully fun.



# Project4 Instructions

You'll implement a simplified version of [netcat](https://netcat.sourceforge.net/), a general-purpose utility for sending and receiving data via TCP/IP.

You'll also replicate the way that an operating system manages multiple TCP connections.

## TCP

![image](357161147-149d1c9f-8fe4-4c21-844a-861f957edf10.png)

See the above image (from [Wikipedia](https://en.wikipedia.org/wiki/Transmission_Control_Protocol)) showing the states and transitions of a TCP server/client. Your implementation should handle all of the *regular* states and transitions, indicated by the solid arrows.

The text by the arrows indicates an impulse and response. The impulse can be an application-level directive (such as LISTEN or CLOSE), which in our case will come from our REPL commands, or it can be flags received in a TCP packet (such as ACK or FIN). For example, the arrow with the text "SYN/SYN+ACK" means that the server *received* a SYN packet, and then responds with a SYN+ACK packet.

As you start to figure out the data flow, the textbook and Wikipedia will be your friends.

## What *is* a socket, anyway?
As with most things in computer systems, a socket is just a data abstraction. Read [here](https://en.wikipedia.org/wiki/Transmission_Control_Protocol#Resource_usage) to get an idea of what kind of data we should store. You can represent and manage this data however you want, as long as it satisfies the RFC.

The important thing with the socket abstraction is that we only allow there to be *one* socket at a time for a given tuple `(source ip, source port, destination ip, destination port)`. Here, I'm referring to the server that *binds* the port as the "destination". The "source" is the device that initiated the connection

Your implementation `MUST` allow multiple socket connections along the same port, even if these multiple connections come from the same device. You can do this by discriminating on the device's port (source port).

When we create a listener on a certain port, we don't yet have the source ip or source port. Think of how you will handle this situation, while ensuring that you will only have one listener for any port at any given time.

## Pitfalls
The following items are some things you need to pay careful attention to. If you have confusing behavior and can't track it down, it might be an issue with one of these...
- IP Identification field
- Checksums
- TCP WindowSize
- TCP Keepalive (a special case)

## What to focus on
You `MUST` functionally handle packets with ACK, SYN, and FIN flags.

You `MAY` handle RST flags.

You `SHOULD NOT` have special handling for PSH, CWR, ECE, or URG flags.

You `MUST NOT` send packets with the `PSH` flag. The way that interacts with the operating system makes it harder to achieve out-of-order and delayed packets, which are important for the evaluation of your solution.

You `SHOULD NOT` have a changing window size in your program, but you `MUST` respond to the window size of the connected netcat client.

You `MUST` resend packets if they are not ACK'd appropriately. You `MAY` have a backoff and timeout strategy for resending.

You `MUST` support multiple socket connections simultaneously. You `MUST` handle these in an asynchronous manner
- Do **not** loop infinitely, while waiting for some data to be received. Use `.await` with `tokio`.
- I recommend making extensive use of Rust MPSC channels, watch channels, arcs, mutexes, and rwlocks.
- Remember, you `MUST NOT` use any "unsafe" Rust.

## Development and debugging

Your program must interoperate with netcat. A great way to figure out what your program should do, then, is to observe what netcat already does.

### Reference

For this example, I'm going to use the IP address 10.0.0.1 and port 2000 as a server.

Start [tcpdump](https://www.redhat.com/sysadmin/tcpdump-part-one) by running: `tcpdump -n -i any port 2000`
- Or you can use tshark as described in Project2, but it's a bit more cumbersome if you're using Docker.
- Look into other flags to display more detailed packet information, as needed.

Start a netcat listener in Docker by running: `nc -vl -q 0 0.0.0.0 2000`
- the flag `-q 0` makes it such that you can close the connection with `CTRL+D`
	- This is important to do proper connection teardown with FIN
- I'll use this IP address and port throughout this README, as these are the defaults in my reference implementation

Start a netcat client in Docker by running: `nc -vb -q 0 0.0.0.0 2000`

In either the server or the client shell, type some text and hit `ENTER`. That text will be sent to the other side and displayed there.

When you're done, initiate a connection close in one of the shells with `CTRL+D`. In tcpdump, you should see the FIN packets for the connection teardown sequence. 

Here's an example tcpdump on my machine:

```tcpdump -nv -A -s0 -i  any port 2000
tcpdump: data link type LINUX_SLL2
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on any, link-type LINUX_SLL2 (Linux cooked v2), snapshot length 262144 bytes
13:38:36.442375 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.37098: Flags [F.], seq 580070246, ack 192663282, win 260, options [nop,nop,TS val 269112976 ecr 269104431], length 0
E..4.b@.@.e_............".+f.{.......(.....
.
V..
5/
13:38:36.484851 lo    In  IP 127.0.0.1.37098 > 127.0.0.1.2000: Flags [.], ack 1, win 260, options [nop,nop,TS val 269113019 ecr 269112976], length 0
E..4..@.@.,..............{..".+g.....(.....
.
V..
V.
13:38:38.964833 lo    In  IP 127.0.0.1.37098 > 127.0.0.1.2000: Flags [F.], seq 1, ack 1, win 260, options [nop,nop,TS val 269115498 ecr 269112976], length 0
E..4..@.@.,..............{..".+g.....(.....
.
`j.
V.
13:38:38.964844 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.37098: Flags [.], ack 2, win 260, options [nop,nop,TS val 269115498 ecr 269115498], length 0
E..4..@.@.<.............".+g.{.............
.
`j.
`j
13:38:39.759027 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [S], seq 1373752730, win 33280, options [mss 65495,sackOK,TS val 269116293 ecr 0,nop,wscale 7], length 0
E..<r.@.@...............Q............0.........
.
c.........
13:38:39.759037 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.51160: Flags [S.], seq 4026782076, ack 1373752731, win 33280, options [mss 65495,sackOK,TS val 269116293 ecr 269116293,nop,wscale 7], length 0
E..<..@.@.<................|Q........0.........
.
c..
c.....
13:38:39.759047 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [.], ack 1, win 260, options [nop,nop,TS val 269116293 ecr 269116293], length 0
E..4r.@.@...............Q......}.....(.....
.
c..
c.
13:38:55.286360 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.51160: Flags [P.], seq 1:23, ack 1, win 260, options [nop,nop,TS val 269131820 ecr 269116293], length 22
E..J..@.@..................}Q........>.....
.
.,.
c.test send from server

13:38:55.286367 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [.], ack 23, win 260, options [nop,nop,TS val 269131820 ecr 269131820], length 0
E..4r.@.@...............Q............(.....
.
.,.
.,
13:38:59.159666 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [P.], seq 1:23, ack 23, win 260, options [nop,nop,TS val 269135693 ecr 269131820], length 22
E..Jr @.@...............Q............>.....
.
.M.
.,test send from client

13:38:59.159673 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.51160: Flags [.], ack 23, win 260, options [nop,nop,TS val 269135693 ecr 269135693], length 0
E..4..@.@...................Q........(.....
.
.M.
.M
13:45:33.997765 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.51160: Flags [F.], seq 23, ack 23, win 260, options [nop,nop,TS val 269530531 ecr 269135693], length 0
E..4..@.@...................Q........(.....
.....
.M
13:45:34.040862 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [.], ack 24, win 260, options [nop,nop,TS val 269530575 ecr 269530531], length 0
E..4r!@.@...............Q............(.....
........
13:46:31.681908 lo    In  IP 127.0.0.1.51160 > 127.0.0.1.2000: Flags [F.], seq 23, ack 24, win 260, options [nop,nop,TS val 269588216 ecr 269530531], length 0
E..4r"@.@...............Q............(.....
........
13:46:31.681914 lo    In  IP 127.0.0.1.2000 > 127.0.0.1.51160: Flags [.], ack 24, win 260, options [nop,nop,TS val 269588216 ecr 269588216], length 0
E..4..@.@.<.................Q.......x......
........
```

...and that's it! Your program must send the same type of data in the same way as netcat. 

### Simulating poor network conditions
You can (and should, to make sure you're handling it properly) test out **imperfect network conditions** by the following:
- Start up your program to create the tun interface
- In a new shell, run something like: `tc qdisc add dev tun0 root netem gap 5 delay 3000ms reorder 25% loss 10%`
	- Adds a 3s delay
	- Introduces reordering every 5 packets
	- Reorder with probability 25%
	- 10% of packets are dropped entirely (requiring retransmission)
	- Note: to remove it, run `tc qdisc del dev tun0 root`
- In another new shell, start up netcat
- Form a socket connection and send data across the line

You should try out different values here to see how well your program handles them. Bump `reorder` and `loss` way up and see what happens!

## REPL protocol

This will be less precisely conveyed than in Project3, but hopefully this is more readable. The following are the different commands that your program must accept.

- `a | accept [PORT NUMBER]`: accept TCP connections at the designated port
- `c | connect [IP ADDRESS] [PORT NUMBER]`: initiate a TCP connection to the designated address and port
- `s | send [SOCKET ID] [DATA]`: send the text data to the designated socket
	- You `MUST` support sending and receiving *really* long messages!
- `close [SOCKET ID]`: close the designated socket.
	- You `MUST` perform the closing handshake.
- `exit`: exit the program entirely.
	- After entering this command, you `MUST` properly close any existing sockets before exiting.

### Output
- When a socket receives its next packet with payload data, it `MUST` immediately print the data payloud to stdout
- Additional informative output is okay, as long as it's not overwhelming and difficult to parse
	- I will verify the correctness of your program by analyzing packets in Wireshark, so you don't have to print out all the packet details
	- Refer to my implementation as an example for what I expect

### Testing your own program
Start up your program, either from the shell or from the RustRover debugger. The code I've provided for you will create a TUN network interface	with address `10.0.0.0` and public-facing destination `10.0.0.1`. Leave these IP addresses as they are.

#### Netcat client
For this, your program acts as the server. In you program REPL, create a listener on a certain port, for example `2000`: `a 2000`

In another shell, start up netcat client using the command `nc -vb -q 0 10.0.0.1 2000`. This will route the connection to the TUN interface.

If the handshake succeeds, you should be able to transmit data.

#### Netcat server
For this, your program acts as the client. 

In another shell, start up netcat server using the command `nc -vl -q 0 10.0.0.0 2000`. This will route the connection to the TUN interface.

In you program REPL, initiate a connection to that IP address and port: `c 10.0.0.0 2000`.

If the handshake succeeds, you should be able to transmit data.


# Submission
## Milestone

For this project, you'll have a milestone to "submit" around halfway through. You'll simply meet as a team with me (the instructor), and we'll talk about your progress. More than anything, this is an opportunity to touch base and catch any red flags with your work.

For this milestone meeting, I will expect the following progress:
- You should be able to perform the 3-way handshake to set up a connection, with your program as the passive *listener*.
	- You do not yet need to support your program as the active initiator of a connection.
- You should support multiple active sockets.
- You should be able to send and receive data over lossless links, with proper ACKing. Display any received data in your program shell.
- You should use the sliding window algorithm for both send and receive buffers.
	- Your receive buffer may have a fixed sliding window (you don't need to have a varying amount of congestion).
- You do *not yet* need to handle packet retransmission, out-of-order packets, or connection teardown.

Be prepared to discuss with me any roadblocks you've faced, and your plan for completing the project. If you have major roadblocks well before this meeting, I will expect that you have already sought guidance from me. Your team's performance for this milestone will constitute a part of your grade for this project. Remember that each team member is graded individually, so you can't have one person pulling all the weight.


## Questions

- What port number(s) cannot be bound?
- - Ports that are already in use by another application or connection cannot be bound again by our program. Additionally, ports below 1024 are considered privileged ports on Linux and generally require administrator permissions to bind. Our implementation also reserves certain ports for its own use, such as ports already registered as listening sockets.
- What is a TUN interface? What exactly does it do?
- - A TUN (network TUNnel) interface is a virtual network interface that operates at the IP layer (Layer 3) of the network stack. Unlike a physical network interface, a TUN interface does not transmit data directly over a physical network. Instead, it allows an application to send and receive raw IP packets through a virtual interface provided by the operating system.

In our project, the TUN interface acts as the connection between our user-space TCP implementation and the operating system's networking stack. Our program reads incoming IP packets from the TUN interface, processes their TCP headers and payloads, and constructs outgoing IP packets to send back through the interface. This allows us to implement TCP functionality ourselves rather than relying on the operating system's built-in TCP implementation.
- Suppose you want to have two streams of communication with one client. One stream will have small amounts of extremely important data. The other stream will have large amounts of less-important data. If we send both of these streams across one TCP connection, and we experience network congestion, we could have _head-of-line blocking_. Search in your textbook and define this term. Then, propose some solutions to mitigate or avoid head-of-line blocking.
-- Head-of-line blocking occurs when a delayed or lost packet prevents subsequent packets from being delivered, even if they have already arrived. In TCP, this happens because data must be delivered in order. 
- - Possible solutions include:
- - - Separate TCP connections: Keep important and less-important data on different connections.
- - - UDP: Avoid TCP's guaranteed in-order delivery when reliability is not required.
- - - QUIC: Use independent streams so packet loss in one stream does not necessarily block others.
  For our scenario, separate TCP connections or QUIC would help ensure important messages aren't delayed by less-important data.


## What to submit
- Push your working code to the main branch of your team's GitHub Repository before the deadline
- Edit the README to answer the above questions
- On Teams, *each* member of the group must individually upload answers to these questions:
	- What did you (as an individual) contribute to this project?
	- What did the other members of your team contribute?
	- Do you have any concerns about your own performance or that of your team members? Any comments will remain confidential, and Dr. Freeman will try to address them in a way that preserves anonymity.
	- After completing this project, what questions do you have about the material we've gone through so far?

## Rubric

Below is a prior rubric, although it is subject to change.

- Send and receive data when user program starts as listener	12%
- Send and receive data when nc starts as listener	10%
- Support multiple connections on same port number	2.5%
- Setup handshake correct	5%
- Closing handshake correct	5%
- exit' command closes open sockets properly	2.5%
- Sends and handles large test text properly (right order and sends all the data from both sides)	10%
- Implementation details (Sliding window, resending, managing TCB)	15%
- Code quality	18%
- Documentation quality	10%
- Readme questions (3 questions)	10%

Your individual grade will scale from here according to your participation level.
