# Names: MAN CHUNG LAM (301661461), Quan Phi (301542412), Oliver Dunkel (301561963)
"""The sending half of the protocol: Go-Back-N and Selective Repeat.

Stop-and-wait is Go-Back-N with a window of one, so build task 1 in a way that
task 2 can widen rather than replace.

Everything below the GIVEN line is written for you, including the argument
parser and the reading of the input file. Implement the class above it.
"""

import argparse
import socket
import struct
import sys
import threading
import time

import config
import segment
from segment import RDTSegment, RdtBuffer


# Bonus: congestion control (slow start, AIMD, Tahoe on timeout, Reno fast
# retransmit). Only for GBN since dup ACKs need cumulative ACKs.
#
# We only turn it on when WINDOW >= CC_MIN_WINDOW. With small windows (like the
# 4 the tasks use) cwnd can't actually limit anything because the path holds
# about 9 segments plus a 20 datagram queue. But it would still drop to 1 on a
# timeout while GBN has to resend all of [base, next), so the trace would show
# next - base > win, and GBN would lose its pipelining after every loss. The
# bonus runs at WINDOW 64 so it's on there. Set to True to force it.
CONGESTION_CONTROL = None          # None = auto, True/False = force on/off
CC_MIN_WINDOW = 16
DUP_ACK_THRESHOLD = 3

# If we hear nothing valid from the receiver for this long while waiting on it,
# we assume it's dead and give up. On hostile a round trip fails ~31% of the
# time, so 5 s of silence (30+ retransmissions) basically can't be just loss.
GIVE_UP = 5.0


class Sender:
    """One direction of a connection, from the application into the channel.

    Two threads. The application thread calls send() and close(); the network
    thread you start in start() owns the socket, receives acknowledgements and
    runs the retransmission timers. They share the window, so decide which lock
    protects which variable and write it down here -- you will be asked.

    Our locking:
      - self.buf.cv (in RdtBuffer) protects the window: slots, base, next,
        limit, closed. Only RdtBuffer's methods touch those.
      - self.lock protects the rest of the shared stuff: rcvEdge, timer (GBN),
        retx, each segment's .deadline, lastHeard, failed, finIndex, cwnd,
        ssthresh, dupAcks.
      - nextIndex is only used by the app thread so it doesn't need a lock.
      We never hold a lock during a socket call or sleep, and we never call
      into the buffer while holding self.lock, so no deadlock from taking the
      two locks in different orders.
    """

    def __init__(self, sock, channelAddr, protocol):
        """Set up the window and the timers.

        The window is a segment.RdtBuffer. Size it with config.WINDOW for now.
        In task 5 you replace that with segment.checkWindow(protocol), which
        returns the same number but refuses to run when the configured window is
        too wide for the sequence space; leave it as config.WINDOW until you
        have written windowLimit, because checkWindow asks windowLimit for the
        answer and cannot work before it exists.

        The buffer owns base, next and the segments themselves, so this class
        never touches slots directly: it calls putNext to admit a segment, get
        to fetch one for retransmission, markAcked when an ACK arrives, and
        setLimit when flow control or congestion control narrows the window.

        Beside it you need the receiver's advertised window and your timer
        deadlines, and one threading.Lock of your own to protect them. That lock
        is yours and is not the buffer's: RdtBuffer has its own Condition
        guarding slots, base and next, and never needs yours. Two primitives,
        two jobs -- a Condition where a thread has to wait for the buffer to
        change, a plain Lock where it only has to read and write your own
        fields without another thread doing so at the same time.

        The indices the buffer keeps never wrap; reduce them into the sequence
        space only when a segment is built, so exactly one place in your code
        has to think about wrapping.

        Timers are deadlines, not threads. Keep the time by which an ACK must
        arrive, and None when no timer is running: one deadline for the whole
        window under Go-Back-N, one per segment under Selective Repeat --
        RDTSegment already has a `deadline` attribute for exactly that.
        Cancelling a timer is then an assignment. The value is config.RTO_INIT
        and it does not change; measuring the path is the bonus.
        """
        self.sock = sock
        self.addr = channelAddr
        self.protocol = protocol
        self.window = segment.checkWindow(protocol)   # N, in segments
        self.buf = RdtBuffer(self.window)
        enabled = (CONGESTION_CONTROL if CONGESTION_CONTROL is not None
                   else self.window >= CC_MIN_WINDOW)
        self.cc = bool(enabled) and protocol == "gbn"

        self.lock = threading.Lock()
        # Flow control: an ACK for index a with rcvWin w means the receiver can
        # take everything up to a + 1 + w (its "right edge"). That edge never
        # goes backwards, so we keep the biggest one we've seen. That way an old
        # reordered ACK can't shrink our window. Usable window = rcvEdge - base.
        # Before any ACK we just assume RCV_BUF.
        self.rcvEdge = config.RCV_BUF
        self.timer = None              # GBN: single timer for the whole window
        self.retx = None               # GBN: next index we still need to resend
        self.lastHeard = time.monotonic()
        self.failed = None             # set to a reason string if we give up
        self.finIndex = None           # index the FIN uses (one past the last data)
        self.cwnd = 1.0                # bonus: congestion window (in segments)
        self.ssthresh = float(self.window)
        self.dupAcks = 0

        self.finAcked = threading.Event()
        self.stopping = threading.Event()
        self.nextIndex = 0             # only the app thread uses this (same as buf.next)
        self.thread = None
        self._applyLimit()             # so the RCV_BUF guess applies to the first segments too

    # --- helpers ---

    def _state(self):
        """Returns (base, next), read together under the buffer's lock."""
        with self.buf.cv:
            return self.buf.base, self.buf.next

    def _effectiveWindow(self, base):
        """How many segments we're allowed out right now:
        min(WINDOW, rcvEdge - base, cwnd). Call with self.lock held."""
        win = max(0, min(self.window, self.rcvEdge - base))
        if self.cc:
            win = min(win, max(1, int(self.cwnd)))
        return win

    def _applyLimit(self):
        base, _ = self._state()
        with self.lock:
            limit = self._effectiveWindow(base)
        self.buf.setLimit(limit)

    def _transmit(self, seg):
        """Send one datagram and write the trace line (no locks held)."""
        try:
            self.sock.sendto(seg.pack(), self.addr)
        except OSError:
            pass
        base, nxt = self._state()
        with self.lock:
            win = self._effectiveWindow(base)
            cwnd = int(self.cwnd) if self.cc else None
        segment.traceSend(seg, base, nxt, win, cwnd)

    def _fail(self, reason):
        with self.lock:
            if self.failed is None:
                self.failed = reason
        self.buf.close()               # wakes up the app thread if it's stuck in putNext

    @staticmethod
    def _seqOf(data):
        if len(data) >= segment.HEADER_LEN:
            seq, ack, flags = struct.unpack(segment.HEADER, data[:segment.HEADER_LEN])[:3]
            return ack if flags & segment.FLAG_ACK else seq
        return -1

    # --- network thread ---

    def start(self):
        """Start the network thread.

        That thread is one loop and nothing else. Give the socket a short
        timeout -- a few milliseconds -- so it wakes whether or not a datagram
        arrived, and each time round:

            * if a datagram arrived, validate it and act on it: an ACK marks
              its segment, may advance base, and clears that segment's
              deadline. Task 3 also reads rcvWin off it and calls setLimit.
            * then compare time.monotonic() against the deadlines you kept and
              retransmit whatever has expired, emitting traceTimeout first.

        Do the socket call outside the buffer's Condition, never inside it.
        """
        self.sock.settimeout(0.005)
        self.thread = threading.Thread(target=self._run, name="sender-net", daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stopping.is_set():
            try:
                data = self.sock.recv(65535)
            except socket.timeout:
                data = None
            except OSError as exc:
                if not self.stopping.is_set():
                    self._fail("socket receive failed: %s" % exc)
                break
            if data:
                self._onDatagram(data)
            self._checkTimers()

    def _onDatagram(self, data):
        reason = RDTSegment.validate(data)
        if reason == "checksum":
            segment.traceCorrupt(self._seqOf(data))
            return
        if reason is not None:
            segment.traceDrop(self._seqOf(data), reason)
            return
        ack = RDTSegment.unpack(data)
        if not ack.isAck:
            segment.traceDrop(ack.seqNum, "flags")   # sender should only ever get ACKs
            return
        now = time.monotonic()

        if ack.isFin:                                # this is the FIN|ACK
            base, nxt = self._state()
            with self.lock:
                self.lastHeard = now
                fin = self.finIndex
                win = self._effectiveWindow(base)
            segment.traceRecv(ack, base, nxt, win, int(self.cwnd) if self.cc else None)
            if fin is not None and ack.ackNum == segment.mask(fin):
                self.finAcked.set()
            return

        with self.lock:
            self.lastHeard = now
        base, nxt = self._state()
        # how far past base is this ack number (has to be done with wraparound)
        offset = segment.mask(ack.ackNum - base)
        inFlight = nxt - base

        # figure out which real index this ACK is for. only new ACKs (or a
        # repeat of the latest one) get to update the right edge
        if segment.inWindow(ack.ackNum, base, inFlight):
            ackIndex = base + offset
        elif self.protocol == "gbn" and base > 0 and ack.ackNum == segment.mask(base - 1):
            ackIndex = base - 1
        elif self.protocol == "sr" and segment.inWindow(ack.ackNum, base - self.window,
                                                        self.window):
            ackIndex = base - self.window + segment.mask(ack.ackNum - (base - self.window))
        else:
            ackIndex = None
        if ackIndex is not None:
            with self.lock:
                self.rcvEdge = max(self.rcvEdge, ackIndex + 1 + ack.rcvWin)

        if self.protocol == "gbn":
            if segment.inWindow(ack.ackNum, base, inFlight):
                # cumulative ACK, so base..base+offset all got there
                for i in range(base, base + offset + 1):
                    self.buf.markAcked(i)
                with self.lock:
                    self.dupAcks = 0
                    if self.cc:
                        if self.cwnd < self.ssthresh:
                            self.cwnd += 1.0                  # slow start
                        else:
                            self.cwnd += 1.0 / self.cwnd      # congestion avoidance
                        self.cwnd = min(self.cwnd, float(self.window))
            elif self.cc and inFlight > 0 and ack.ackNum == segment.mask(base - 1):
                # duplicate ACK = something after base showed up out of order
                with self.lock:
                    self.dupAcks += 1
                    fast = self.dupAcks == DUP_ACK_THRESHOLD
                    if fast:
                        self.ssthresh = max(2.0, self.cwnd / 2)
                        self.cwnd = self.ssthresh          # Reno, so not all the way to 1
                        self.timer = now + config.RTO_INIT
                        # GBN receiver threw away everything after the gap,
                        # so go back to base now instead of waiting for the timer
                        self.retx = base
        else:
            if segment.inWindow(ack.ackNum, base, inFlight):
                index = base + offset                 # SR acks one segment
                held = self.buf.get(index)
                if held is not None:
                    with self.lock:
                        held.deadline = None          # stop its timer
                self.buf.markAcked(index)

        newBase, newNext = self._state()
        if self.protocol == "gbn" and newBase != base:
            with self.lock:     # restart timer if stuff is still out, otherwise stop it
                self.timer = now + config.RTO_INIT if newNext > newBase else None
        self._applyLimit()
        with self.lock:
            win = self._effectiveWindow(newBase)
            cwnd = int(self.cwnd) if self.cc else None
        segment.traceRecv(ack, newBase, newNext, win, cwnd)

        if self.protocol == "gbn":
            self._pump()

    def _pump(self):
        """GBN resend: send from self.retx up to next, as much as the window
        allows. Without congestion control the window covers all of
        [base, next) so this just resends everything (normal GBN). With cwnd
        cut after a loss it only resends cwnd segments and does the rest as
        ACKs come back, kind of like TCP after a timeout. The base segment is
        always allowed so the zero-window probe still gets retransmitted."""
        while True:
            base, nxt = self._state()
            with self.lock:
                r = self.retx
                if r is None:
                    return
                r = max(r, base)              # an ACK might have moved base past it
                if r >= nxt:
                    self.retx = None
                    return
                if r > base and r - base >= self._effectiveWindow(base):
                    self.retx = r             # window full, wait for more ACKs
                    return
                self.retx = r + 1
            seg = self.buf.get(r)
            if seg is not None:
                self._transmit(seg)

    def _checkTimers(self):
        now = time.monotonic()
        base, nxt = self._state()

        with self.lock:
            waiting = nxt > base or (self.finIndex is not None and not self.finAcked.is_set())
            silent = now - self.lastHeard > GIVE_UP
        if waiting and silent:
            self._fail("no acknowledgement from the receiver for %.0f s" % GIVE_UP)
            return

        if self.protocol == "gbn":
            with self.lock:
                expired = self.timer is not None and now >= self.timer
                if expired:
                    if nxt > base:
                        self.timer = now + config.RTO_INIT
                    else:
                        self.timer = None
                    if self.cc and nxt > base:
                        self.ssthresh = max(2.0, self.cwnd / 2)   # Tahoe
                        self.cwnd = 1.0
                        self.dupAcks = 0
                if expired and nxt > base:
                    self.retx = base                       # go back to base
            if expired and nxt > base:
                self._applyLimit()
                segment.traceTimeout(segment.mask(base), base, nxt)
                self._pump()
        else:
            for i in range(base, nxt):
                seg = self.buf.get(i)
                if seg is None:
                    continue
                with self.lock:
                    expired = (not seg.acked and seg.deadline is not None
                               and now >= seg.deadline)
                    if expired:
                        seg.deadline = now + config.RTO_INIT
                if expired:                                 # SR: just resend this one
                    segment.traceTimeout(seg.seqNum, base, nxt)
                    self._transmit(seg)

    # --- app side ---

    def send(self, payload):
        """Hand one segment's worth of data to the protocol.

        Blocks while the window is full, and returns True once the segment has
        been accepted for transmission, or False if the transfer has failed.

        One exception to blocking: if the receiver has advertised a window of
        zero and nothing is outstanding, no acknowledgement will ever arrive to
        reopen it, because there is nothing left to acknowledge. After
        config.PERSIST seconds, transmit anyway.
        """
        index = self.nextIndex
        # only place we mask the index into a wire seq number
        seg = RDTSegment(seqNum=segment.mask(index), flags=0, payload=payload)
        while True:
            if self.failed is not None:
                return False
            if self.buf.putNext(seg, timeout=config.PERSIST):
                break
            if self.failed is not None:
                return False
            with self.lock:
                closedWindow = self.rcvEdge <= self.nextIndex
            if closedWindow and self.buf.outstanding() == 0:
                # persist timer ran out -> send it anyway as a zero window probe
                self.buf.putNext(seg, force=True)
                break
        self.nextIndex += 1
        now = time.monotonic()
        with self.lock:
            seg.deadline = now + config.RTO_INIT           # SR per-segment timer
            if self.timer is None:
                self.timer = now + config.RTO_INIT         # GBN timer
        self._transmit(seg)
        return True

    def close(self):
        """Wait for every segment to be acknowledged, then take the connection
        down: send a FIN, retransmit it if it is lost, and return True once it
        has been acknowledged. Return False if the connection could not be
        closed. Must return within a bounded time in either case.
        """
        # wait until everything is ACKed (or we failed - the network thread
        # gives up after GIVE_UP seconds so this can't wait forever)
        while self.buf.outstanding() > 0 and self.failed is None:
            time.sleep(0.005)
        if self.failed is None:
            fin = RDTSegment(seqNum=segment.mask(self.nextIndex), flags=segment.FLAG_FIN)
            with self.lock:
                self.finIndex = self.nextIndex
                self.lastHeard = time.monotonic()
            self._transmit(fin)
            while not self.finAcked.wait(config.RTO_INIT):
                if self.failed is not None:
                    break
                base, nxt = self._state()
                segment.traceTimeout(fin.seqNum, base, nxt)   # FIN uses the same RTO as data
                self._transmit(fin)
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)
        return self.failed is None and self.finAcked.is_set()


# ============================================================================
# GIVEN - do not modify anything below this line.
#
# Argument parsing, socket setup and the reading of the input file. The grading
# script invokes exactly these options, and none of this is what the project is
# teaching, so it is handed to you rather than assigned.
# ============================================================================

def parseArgs(argv):
    ap = argparse.ArgumentParser(description="CMPT 371 Project 3 - RDT sender")
    ap.add_argument("--channel", type=int, required=True,
                    help="the port channel.py printed for the sender side")
    ap.add_argument("--in", dest="inPath", required=True, help="file to send")
    ap.add_argument("--protocol", default="gbn", choices=("gbn", "sr"))
    ap.add_argument("--trace", default=None, help="write the event log here")
    return ap.parse_args(argv)


def openSocket():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((config.HOST, 0))
    # A generous receive buffer: a burst of acknowledgements that arrives while
    # this program is busy elsewhere is otherwise dropped by the operating
    # system, and looks exactly like loss the channel never injected.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    return sock


def main(argv=None):
    args = parseArgs(argv if argv is not None else sys.argv[1:])
    if (not isinstance(segment.SEED, int) or isinstance(segment.SEED, bool)
            or segment.SEED <= 0):
        sys.exit("set SEED at the top of segment.py to your Canvas group number")
    segment.traceOpen(args.trace)

    data = open(args.inPath, "rb").read()
    sock = openSocket()
    sender = Sender(sock, (config.HOST, args.channel), args.protocol)
    sender.start()
    for i in range(0, len(data), config.MSS):
        if not sender.send(data[i:i + config.MSS]):
            break
    try:
        ok = sender.close()
    except NotImplementedError:
        # Graceful teardown is task 4. Until it is written, give the last window
        # time to be acknowledged and then exit cleanly, so that the tasks
        # before it are still graded on the bytes that arrived rather than on
        # how the connection ended. This costs two seconds and nothing else.
        time.sleep(2.0)
        ok = True
    sock.close()
    if not ok:
        print("transfer failed: %s" % (getattr(sender, "failed", None) or "unknown"),
              file=sys.stderr)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
