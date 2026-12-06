# Names: MAN CHUNG LAM (301661461), MEMBER TWO (300000002), MEMBER THREE (300000003)
"""The receiving half of the protocol: Go-Back-N and Selective Repeat.

Go-Back-N keeps a receive window of one and buffers nothing. Selective Repeat
buffers out-of-order segments and acknowledges each one individually, and must
acknowledge again any segment it has already delivered.

Everything below the GIVEN line is written for you, including the argument
parser, the registration datagram and the writing of the output file.
Implement the class above it.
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


# Like TIME_WAIT: after we answer a FIN we stay around this long (counted from
# the most recent FIN) in case our FIN|ACK got lost and the sender asks again.
# We first tried 2 x RTO but if the FIN|ACK and then the resent FIN are both
# lost (~3% of runs on hostile) the sender gets no answer. 2 s gives it ~13
# more tries and we still exit pretty quickly.
LINGER = max(2.0, 10 * config.RTO_INIT)


class Receiver:
    """One direction of a connection, from the channel into the application.

    Two threads. The network thread you start in start() owns the socket and
    decides what to do with each arriving segment; the application thread calls
    receive() and blocks until there is something in order to hand it.

    Our locking:
      - self.buf.cv (in RdtBuffer) protects slots, base, next and closed. The
        app thread waits on it in getNext().
      - self.lock protects finIndex and lastFin (network thread writes them,
        waitClosed() reads them from the main thread).
      - window, protocol and socket never change after __init__.
    """

    def __init__(self, sock, channelAddr, protocol):
        """Set up the receive buffer.

        One segment.RdtBuffer of config.RCV_BUF slots holds everything. A
        segment enters it at the index its sequence number names and leaves it
        when the application reads that index, so in-order, exactly-once
        delivery comes out of the buffer rather than out of code you write, and
        the space left in it is what rcvWin advertises.

        Two indices matter and they are not the same:

            buf.base          the next index the APPLICATION has not read
            buf.firstEmpty()  the next index YOU have not received  (rcvBase)

        A slow application leaves segments sitting between them. Compare an
        arriving segment against firstEmpty(), never against base.

        Selective Repeat also needs the width of its receive window, which is
        config.WINDOW until task 5 and segment.checkWindow(protocol) afterward.
        Go-Back-N never needs it: its receive window is one segment.
        """
        self.sock = sock
        self.addr = channelAddr
        self.protocol = protocol
        # SR receive window. GBN only really uses 1, but we still call
        # checkWindow so a bad config gets rejected on both ends.
        self.window = segment.checkWindow(protocol)
        self.buf = RdtBuffer(config.RCV_BUF)
        self.lock = threading.Lock()
        self.finIndex = None     # index of the FIN once we've accepted it
        self.lastFin = None      # when the last FIN came in
        self.stopping = threading.Event()
        self.thread = None

    # --- helpers ---

    def _recvWindow(self):
        return self.window if self.protocol == "sr" else 1

    def _sendAck(self, ackNum, rcvBase, flags=segment.FLAG_ACK):
        """Send an ACK. ackNum should already be masked. rcvWin = free slots right now."""
        ack = RDTSegment(ackNum=ackNum, flags=flags, rcvWin=self.buf.freeSlots())
        try:
            self.sock.sendto(ack.pack(), self.addr)
        except OSError:
            pass
        segment.traceSend(ack, rcvBase, rcvBase + self._recvWindow(), ack.rcvWin)

    @staticmethod
    def _seqOf(data):
        if len(data) >= segment.HEADER_LEN:
            seq, ack, flags = struct.unpack(segment.HEADER, data[:segment.HEADER_LEN])[:3]
            return ack if flags & segment.FLAG_ACK else seq
        return -1

    # --- network thread ---

    def start(self):
        """Start the network thread.

        One loop: read a datagram, validate() it, and decide. Compare seqNum
        against firstEmpty() and branch on the protocol -- a receive window of
        one for Go-Back-N, of N for Selective Repeat. Every
        branch either acknowledges or deliberately says nothing, and which is
        which is the protocol; see each task for the rules.

        Task 5 adds one hazard worth knowing about now. When a gap is filled,
        several buffered segments become deliverable at once, and putSeqNum can
        block if the application has not kept up -- on this thread, which then
        stops reading the socket. That is not a bug to fix here; it is what
        flow control in task 3 exists to prevent. Keep the socket call and the
        delivery outside the buffer's Condition and it stays survivable.
        """
        self.sock.settimeout(0.005)
        self.thread = threading.Thread(target=self._run, name="receiver-net", daemon=True)
        self.thread.start()

    def _run(self):
        while not self.stopping.is_set():
            try:
                data = self.sock.recv(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            if data:
                self._onDatagram(data)

    def _onDatagram(self, data):
        reason = RDTSegment.validate(data)
        if reason == "checksum":
            segment.traceCorrupt(self._seqOf(data))   # drop it, don't ACK
            return
        if reason is not None:
            segment.traceDrop(self._seqOf(data), reason)
            return
        seg = RDTSegment.unpack(data)
        if seg.isAck:
            segment.traceDrop(seg.seqNum, "flags")     # receiver shouldn't get ACKs
            return

        rcvBase = self.buf.firstEmpty()   # first index we haven't received yet
        segment.traceRecv(seg, rcvBase, rcvBase + self._recvWindow(), self.buf.freeSlots())

        if seg.isFin:
            self._onFin(seg, rcvBase)
            return
        with self.lock:
            finished = self.finIndex is not None
        if finished:
            segment.traceDrop(seg.seqNum, "window")    # ignore data after the FIN
            return
        if self.protocol == "gbn":
            self._onDataGbn(seg, rcvBase)
        else:
            self._onDataSr(seg, rcvBase)

    def _onFin(self, seg, rcvBase):
        first = False
        with self.lock:
            if self.finIndex is None and seg.seqNum == segment.mask(rcvBase):
                # we have all the data before it
                self.finIndex = rcvBase
                first = True
            accept = (self.finIndex is not None
                      and seg.seqNum == segment.mask(self.finIndex))
            if accept:
                self.lastFin = time.monotonic()
        if not accept:
            segment.traceDrop(seg.seqNum, "window")
            return
        self._sendAck(seg.seqNum, rcvBase, segment.FLAG_ACK | segment.FLAG_FIN)
        if first:
            self.buf.close()     # end of stream, getNext returns None once it's empty

    def _onDataGbn(self, seg, rcvBase):
        # GBN only accepts exactly rcvBase (compare masked values)
        if seg.seqNum == segment.mask(rcvBase):
            seg.index = rcvBase
            if self.buf.putSeqNum(seg, rcvBase):
                rcvBase += 1
            else:
                segment.traceDrop(seg.seqNum, "window")   # buffer full (flow control)
        else:
            segment.traceDrop(seg.seqNum, "window")
        # ACK the last in-order segment. no ACK at all until we have segment 0
        if rcvBase > 0:
            self._sendAck(segment.mask(rcvBase - 1), rcvBase)

    def _onDataSr(self, seg, rcvBase):
        n = self.window
        if segment.inWindow(seg.seqNum, rcvBase, n):
            index = rcvBase + segment.mask(seg.seqNum - rcvBase)
            seg.index = index
            if self.buf.putSeqNum(seg, index):
                self._sendAck(seg.seqNum, rcvBase)         # SR acks each segment
            elif self.buf.get(index) is not None:
                segment.traceDrop(seg.seqNum, "dup")       # we already have it
                self._sendAck(seg.seqNum, rcvBase)
            else:
                # in the window but the buffer is full. drop it and re-ACK the
                # last in-order one so the sender gets our current rcvWin
                # (without us claiming we got this segment)
                segment.traceDrop(seg.seqNum, "window")
                if rcvBase > 0:
                    self._sendAck(segment.mask(rcvBase - 1), rcvBase)
        elif segment.inWindow(seg.seqNum, rcvBase - n, n):
            # old one we already delivered, our ACK probably got lost, so ACK again
            segment.traceDrop(seg.seqNum, "dup")
            self._sendAck(seg.seqNum, rcvBase)
        else:
            segment.traceDrop(seg.seqNum, "window")        # outside both ranges, no ACK

    # --- app side ---

    def receive(self):
        """Return one segment's payload, in order, blocking until there is one.

        Return None once the sender has closed the connection and everything
        has been handed over. Each segment must be returned exactly once, ever,
        however many times it arrives.
        """
        seg = self.buf.getNext()
        if seg is None:
            return None
        segment.traceDeliver(seg.index, seg.length)   # real index, not the wrapped one
        return seg.payload

    def waitClosed(self):
        """Block until the connection has been taken down, and report whether
        it was taken down cleanly.

        After acknowledging a FIN, do not exit immediately: if that
        acknowledgement is lost the sender will ask again, and there is nobody
        left to answer. Wait a bounded time, answer any further FIN, and only
        then return.
        """
        while True:
            with self.lock:
                fin, last = self.finIndex, self.lastFin
            if fin is None:
                ok = False
                break
            if time.monotonic() - last >= LINGER:
                ok = True
                break
            time.sleep(0.02)
        self.stopping.set()
        if self.thread is not None:
            self.thread.join(timeout=1.0)
        return ok


# ============================================================================
# GIVEN - do not modify anything below this line.
#
# Argument parsing, socket setup, registration with the channel and the writing
# of the output file, including the --slow pacing that fills the receive buffer.
# The grading script invokes exactly these options, and none of this is what the
# project is teaching, so it is handed to you rather than assigned.
# ============================================================================

def parseArgs(argv):
    ap = argparse.ArgumentParser(description="CMPT 371 Project 3 - RDT receiver")
    ap.add_argument("--channel", type=int, required=True,
                    help="the port channel.py printed for the receiver side")
    ap.add_argument("--out", required=True, help="write the received file here")
    ap.add_argument("--protocol", default="gbn", choices=("gbn", "sr"))
    ap.add_argument("--trace", default=None, help="write the event log here")
    ap.add_argument("--slow", type=int, default=0,
                    help="milliseconds the application spends on each segment")
    return ap.parse_args(argv)


def openSocket(channelPort):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((config.HOST, 0))
    # A generous receive buffer: a burst that arrives while this program is
    # busy elsewhere is otherwise dropped by the operating system, and looks
    # exactly like loss the channel never injected.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    # One empty datagram announces this end to the channel, which has no other
    # way to learn where to forward. Empty datagrams are never forwarded.
    sock.sendto(b"", (config.HOST, channelPort))
    return sock


IDLE_EXIT = 5.0  # seconds without a delivered segment before giving up


def application(receiver, outPath, slowMs, progress):
    """Drain delivered payloads into the output file, optionally slowly."""
    with open(outPath, "wb") as out:
        while True:
            payload = receiver.receive()
            if payload is None:
                return
            out.write(payload)
            out.flush()
            progress[0] = time.monotonic()
            if slowMs:
                time.sleep(slowMs / 1000.0)


def main(argv=None):
    args = parseArgs(argv if argv is not None else sys.argv[1:])
    if (not isinstance(segment.SEED, int) or isinstance(segment.SEED, bool)
            or segment.SEED <= 0):
        sys.exit("set SEED at the top of segment.py to your Canvas group number")
    segment.traceOpen(args.trace)

    sock = openSocket(args.channel)
    receiver = Receiver(sock, (config.HOST, args.channel), args.protocol)
    receiver.start()

    # The application runs on its own thread so that this one can notice a
    # stream that has stopped arriving. Graceful teardown is task 4; until it is
    # written, nothing ever makes receive() return None and this program would
    # otherwise hang after the last segment, failing the earlier tasks as well.
    # Whatever was delivered has already been written, and the grading script
    # compares the file, so exiting here loses nothing that was received.
    progress = [time.monotonic()]
    worker = threading.Thread(target=application,
                              args=(receiver, args.out, args.slow, progress),
                              daemon=True)
    worker.start()
    while worker.is_alive():
        worker.join(timeout=0.25)
        if time.monotonic() - progress[0] > IDLE_EXIT:
            break
    ok = receiver.waitClosed() if not worker.is_alive() else True
    sock.close()
    if not ok:
        print("transfer failed: the sender stopped before closing", file=sys.stderr)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
