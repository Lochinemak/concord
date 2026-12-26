package main

/*
#include "cweft.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/congwa/weft/core/config"
	"github.com/congwa/weft/kernel"
)

const (
	tcpRxCap    = 256 * 1024
	tcpTxCap    = 256 * 1024
	udpQueueCap = 256
	udpMaxSize  = 65535
)

type nodeConfig struct {
	Name          string   `json:"name"`
	User          string   `json:"user"`
	Password      string   `json:"password"`
	ChainPassword string   `json:"chain_password"`
	Entries       []string `json:"entries"`
	Paths         int      `json:"paths"`
	Hop           string   `json:"hop"`
	AlwaysOn      bool     `json:"always_on"`
	Look          string   `json:"look"`
	LookName      string   `json:"look_name"`
	IPVersion     int32    `json:"ip_version"`
	Share         string   `json:"share"`
}

type nodeEntry struct {
	node      *kernel.Node
	cb        C.cw_callbacks
	ipVersion int32
	closed    atomic.Bool
}

type tcpEntry struct {
	conn net.Conn
	fn   C.cw_ready_fn
	user C.uint64_t

	rxMu     sync.Mutex
	rxBuf    []byte
	rxEOF    bool
	rxErr    error
	rxClosed bool
	rxSpace  chan struct{}

	txMu       sync.Mutex
	txBuf      []byte
	txCloseWr  bool
	txClosed   bool
	txErr      error
	txData     chan struct{}
	closeOnce  sync.Once
}

type udpPacket struct {
	data []byte
	addr string
}

type udpEntry struct {
	pc   net.PacketConn
	fn   C.cw_ready_fn
	user C.uint64_t

	rxMu      sync.Mutex
	rxQueue   []udpPacket
	rxClosed  bool
	rxErr     error
	rxSpace   chan struct{}
	closeOnce sync.Once
}

var (
	nextHandle atomic.Int64

	nodesMu sync.RWMutex
	nodes   = map[int64]*nodeEntry{}

	tcpsMu sync.RWMutex
	tcps   = map[int64]*tcpEntry{}

	udpsMu sync.RWMutex
	udps   = map[int64]*udpEntry{}
)

func main() {}

func writeErr(out *C.char, outLen *C.size_t, msg string) {
	if out == nil || outLen == nil || *outLen == 0 {
		return
	}
	capN := int(*outLen)
	dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), capN)
	n := copy(dst, msg)
	*outLen = C.size_t(n)
}

func cStringBytes(ptr *C.char, length C.size_t) string {
	if ptr == nil || length == 0 {
		return ""
	}
	return C.GoStringN(ptr, C.int(length))
}

//export cw_abi_version
func cw_abi_version() C.int32_t {
	return C.CW_ABI_VERSION
}

//export cw_node_open
func cw_node_open(
	cfgPtr *C.char,
	cfgLen C.size_t,
	cb *C.cw_callbacks,
	errBuf *C.char,
	errLen *C.size_t,
) C.int64_t {
	if cb == nil {
		writeErr(errBuf, errLen, "missing callbacks")
		return 0
	}
	var cfg nodeConfig
	if err := json.Unmarshal([]byte(cStringBytes(cfgPtr, cfgLen)), &cfg); err != nil {
		writeErr(errBuf, errLen, fmt.Sprintf("invalid weft config json: %v", err))
		return 0
	}
	callbacks := *cb
	entry := &nodeEntry{cb: callbacks, ipVersion: cfg.IPVersion}

	resolveFn := func(_ context.Context, host string) ([]netip.Addr, error) {
		if entry.closed.Load() {
			return nil, net.ErrClosed
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			return []netip.Addr{ip.Unmap()}, nil
		}
		buf := make([]byte, 4096)
		hostBytes := []byte(host)
		var hostPtr *C.char
		if len(hostBytes) > 0 {
			hostPtr = (*C.char)(unsafe.Pointer(&hostBytes[0]))
		}
		n := C.cw_call_resolve(
			callbacks,
			hostPtr,
			C.size_t(len(hostBytes)),
			C.int32_t(entry.ipVersion),
			(*C.char)(unsafe.Pointer(&buf[0])),
			C.size_t(len(buf)),
		)
		runtime.KeepAlive(hostBytes)
		runtime.KeepAlive(buf)
		if n <= 0 {
			return nil, fmt.Errorf("resolve %q failed", host)
		}
		raw := strings.TrimSpace(string(buf[:n]))
		if raw == "" {
			return nil, fmt.Errorf("resolve %q returned no addresses", host)
		}
		var out []netip.Addr
		for _, part := range strings.Split(raw, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if addr, err := netip.ParseAddr(part); err == nil {
				out = append(out, addr.Unmap())
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("resolve %q returned no valid addresses", host)
		}
		return out, nil
	}

	controlFn := func(network, address string, c syscall.RawConn) error {
		if entry.closed.Load() {
			return net.ErrClosed
		}
		ipv6 := C.int32_t(0)
		if strings.HasSuffix(network, "6") {
			ipv6 = 1
		} else if ap, err := netip.ParseAddrPort(address); err == nil && ap.Addr().Unmap().Is6() {
			ipv6 = 1
		}
		addrBytes := []byte(address)
		var addrPtr *C.char
		if len(addrBytes) > 0 {
			addrPtr = (*C.char)(unsafe.Pointer(&addrBytes[0]))
		}
		var ok C.int32_t = 1
		ctrlErr := c.Control(func(fd uintptr) {
			ok = C.cw_call_prepare_socket(callbacks, C.int64_t(fd), ipv6, addrPtr, C.size_t(len(addrBytes)))
		})
		runtime.KeepAlive(addrBytes)
		if ctrlErr != nil {
			return ctrlErr
		}
		if ok == 0 {
			return errors.New("prepare_socket refused socket")
		}
		return nil
	}

	logFn := kernel.Logger(func(level slog.Level, line string) {
		if entry.closed.Load() {
			return
		}
		lvl := C.int32_t(C.CW_LOG_DEBUG)
		switch {
		case level >= slog.LevelWarn:
			lvl = C.CW_LOG_WARN
		case level >= slog.LevelInfo:
			lvl = C.CW_LOG_INFO
		}
		msgBytes := []byte(line)
		var msgPtr *C.char
		if len(msgBytes) > 0 {
			msgPtr = (*C.char)(unsafe.Pointer(&msgBytes[0]))
		}
		C.cw_call_log(callbacks, lvl, msgPtr, C.size_t(len(msgBytes)))
		runtime.KeepAlive(msgBytes)
	})

	node, err := kernel.New(kernel.Options{
		Node: config.Node{
			Name:          cfg.Name,
			User:          cfg.User,
			Password:      cfg.Password,
			ChainPassword: cfg.ChainPassword,
			Entries:       cfg.Entries,
			Paths:         cfg.Paths,
			Hop:           cfg.Hop,
			AlwaysOn:      cfg.AlwaysOn,
			Look:          cfg.Look,
			LookName:      cfg.LookName,
		},
		Resolve: resolveFn,
		Control: controlFn,
		Log:     logFn,
		Share:   "",
	})
	if err != nil {
		writeErr(errBuf, errLen, err.Error())
		return 0
	}
	entry.node = node
	id := nextHandle.Add(1)
	nodesMu.Lock()
	nodes[id] = entry
	nodesMu.Unlock()
	return C.int64_t(id)
}

func getNode(id int64) *nodeEntry {
	nodesMu.RLock()
	n := nodes[id]
	nodesMu.RUnlock()
	return n
}

//export cw_node_start
func cw_node_start(nodeID C.int64_t) {
	if n := getNode(int64(nodeID)); n != nil && !n.closed.Load() {
		go n.node.Start()
	}
}

//export cw_node_close
func cw_node_close(nodeID C.int64_t) {
	id := int64(nodeID)
	nodesMu.Lock()
	n := nodes[id]
	delete(nodes, id)
	nodesMu.Unlock()
	if n != nil {
		n.closed.Store(true)
		go func() {
			_ = n.node.Close()
			debug.FreeOSMemory()
		}()
	}
}

//export cw_tcp_dial
func cw_tcp_dial(
	nodeID C.int64_t,
	hostPtr *C.char,
	hostLen C.size_t,
	port C.uint16_t,
	timeoutMs C.int64_t,
	readyFn C.cw_ready_fn,
	streamUser C.uint64_t,
	errBuf *C.char,
	errLen *C.size_t,
) C.int64_t {
	n := getNode(int64(nodeID))
	if n == nil || n.closed.Load() {
		writeErr(errBuf, errLen, "weft node closed")
		return 0
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeoutMs > 0 {
		ctx, cancel = context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
		defer cancel()
	}
	host := cStringBytes(hostPtr, hostLen)
	c, err := n.node.DialTCP(ctx, host, uint16(port))
	if err != nil {
		writeErr(errBuf, errLen, err.Error())
		return 0
	}
	te := &tcpEntry{
		conn:    c,
		fn:      readyFn,
		user:    streamUser,
		rxSpace: make(chan struct{}, 1),
		txData:  make(chan struct{}, 1),
	}
	id := nextHandle.Add(1)
	tcpsMu.Lock()
	tcps[id] = te
	tcpsMu.Unlock()
	go te.readLoop()
	go te.writeLoop()
	return C.int64_t(id)
}

func (t *tcpEntry) wake(events C.int32_t) {
	C.cw_call_ready(t.fn, t.user, events)
}

func (t *tcpEntry) readLoop() {
	tmp := make([]byte, 32*1024)
	for {
		t.rxMu.Lock()
		for len(t.rxBuf) >= tcpRxCap && !t.rxClosed {
			t.rxMu.Unlock()
			<-t.rxSpace
			t.rxMu.Lock()
		}
		if t.rxClosed {
			t.rxMu.Unlock()
			return
		}
		t.rxMu.Unlock()

		n, err := t.conn.Read(tmp)
		t.rxMu.Lock()
		closed := t.rxClosed
		if n > 0 && !closed {
			t.rxBuf = append(t.rxBuf, tmp[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				t.rxEOF = true
			} else {
				t.rxErr = err
			}
			t.rxMu.Unlock()
			if !closed {
				t.wake(C.CW_EVENT_READ | C.CW_EVENT_CLOSE)
			}
			return
		}
		t.rxMu.Unlock()
		if n > 0 && !closed {
			t.wake(C.CW_EVENT_READ)
		}
	}
}

func (t *tcpEntry) writeLoop() {
	for {
		t.txMu.Lock()
		for len(t.txBuf) == 0 && !t.txCloseWr && !t.txClosed {
			t.txMu.Unlock()
			<-t.txData
			t.txMu.Lock()
		}
		if t.txClosed {
			t.txMu.Unlock()
			return
		}
		chunk := t.txBuf
		t.txBuf = nil
		closeWr := t.txCloseWr
		t.txMu.Unlock()

		if len(chunk) > 0 {
			if _, err := t.conn.Write(chunk); err != nil {
				t.txMu.Lock()
				closed := t.txClosed
				t.txErr = err
				t.txMu.Unlock()
				if !closed {
					t.wake(C.CW_EVENT_WRITE | C.CW_EVENT_CLOSE)
				}
				return
			}
			t.txMu.Lock()
			closed := t.txClosed
			t.txMu.Unlock()
			if !closed {
				t.wake(C.CW_EVENT_WRITE)
			}
		}
		if closeWr {
			if cw, ok := t.conn.(interface{ CloseWrite() error }); ok {
				_ = cw.CloseWrite()
			}
			t.txMu.Lock()
			closed := t.txClosed
			t.txMu.Unlock()
			if !closed {
				t.wake(C.CW_EVENT_WRITE)
			}
			return
		}
	}
}

func (t *tcpEntry) close() {
	t.closeOnce.Do(func() {
		t.rxMu.Lock()
		t.rxClosed = true
		t.rxMu.Unlock()
		select {
		case t.rxSpace <- struct{}{}:
		default:
		}
		t.txMu.Lock()
		t.txClosed = true
		t.txMu.Unlock()
		select {
		case t.txData <- struct{}{}:
		default:
		}
		_ = t.conn.Close()
	})
}

func getTCP(id int64) *tcpEntry {
	tcpsMu.RLock()
	t := tcps[id]
	tcpsMu.RUnlock()
	return t
}

//export cw_tcp_read
func cw_tcp_read(connID C.int64_t, out *C.uint8_t, capN C.size_t) C.int64_t {
	t := getTCP(int64(connID))
	if t == nil {
		return C.CW_IO_CLOSED
	}
	t.rxMu.Lock()
	defer t.rxMu.Unlock()
	if len(t.rxBuf) > 0 {
		if out == nil || capN == 0 {
			return 0
		}
		wasFull := len(t.rxBuf) >= tcpRxCap
		dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(capN))
		n := copy(dst, t.rxBuf)
		if n == len(t.rxBuf) {
			t.rxBuf = t.rxBuf[:0]
		} else {
			t.rxBuf = append(t.rxBuf[:0], t.rxBuf[n:]...)
		}
		if wasFull && len(t.rxBuf) < tcpRxCap {
			select {
			case t.rxSpace <- struct{}{}:
			default:
			}
		}
		return C.int64_t(n)
	}
	if t.rxClosed {
		return C.CW_IO_CLOSED
	}
	if t.rxEOF {
		return 0
	}
	if t.rxErr != nil {
		return C.CW_IO_FAILED
	}
	return C.CW_IO_AGAIN
}

//export cw_tcp_write
func cw_tcp_write(connID C.int64_t, data *C.uint8_t, dataLen C.size_t) C.int64_t {
	t := getTCP(int64(connID))
	if t == nil {
		return C.CW_IO_CLOSED
	}
	t.txMu.Lock()
	defer t.txMu.Unlock()
	if t.txClosed || t.txCloseWr {
		return C.CW_IO_CLOSED
	}
	if t.txErr != nil {
		return C.CW_IO_FAILED
	}
	avail := tcpTxCap - len(t.txBuf)
	if avail <= 0 {
		return C.CW_IO_AGAIN
	}
	n := int(dataLen)
	if n > avail {
		n = avail
	}
	if n > 0 && data != nil {
		src := unsafe.Slice((*byte)(unsafe.Pointer(data)), n)
		t.txBuf = append(t.txBuf, src...)
		select {
		case t.txData <- struct{}{}:
		default:
		}
	}
	return C.int64_t(n)
}

//export cw_tcp_close_write
func cw_tcp_close_write(connID C.int64_t) C.int32_t {
	t := getTCP(int64(connID))
	if t == nil {
		return C.CW_IO_CLOSED
	}
	t.txMu.Lock()
	t.txCloseWr = true
	t.txMu.Unlock()
	select {
	case t.txData <- struct{}{}:
	default:
	}
	return 0
}

//export cw_tcp_close
func cw_tcp_close(connID C.int64_t) {
	id := int64(connID)
	tcpsMu.Lock()
	t := tcps[id]
	delete(tcps, id)
	tcpsMu.Unlock()
	if t != nil {
		t.close()
	}
}

//export cw_udp_open
func cw_udp_open(
	nodeID C.int64_t,
	readyFn C.cw_ready_fn,
	udpUser C.uint64_t,
	errBuf *C.char,
	errLen *C.size_t,
) C.int64_t {
	n := getNode(int64(nodeID))
	if n == nil || n.closed.Load() {
		writeErr(errBuf, errLen, "weft node closed")
		return 0
	}
	pc, err := n.node.ListenPacket(context.Background())
	if err != nil {
		writeErr(errBuf, errLen, err.Error())
		return 0
	}
	ue := &udpEntry{
		pc:      pc,
		fn:      readyFn,
		user:    udpUser,
		rxSpace: make(chan struct{}, 1),
	}
	id := nextHandle.Add(1)
	udpsMu.Lock()
	udps[id] = ue
	udpsMu.Unlock()
	go ue.readLoop()
	return C.int64_t(id)
}

func (u *udpEntry) readLoop() {
	buf := make([]byte, udpMaxSize)
	for {
		u.rxMu.Lock()
		for len(u.rxQueue) >= udpQueueCap && !u.rxClosed {
			u.rxMu.Unlock()
			<-u.rxSpace
			u.rxMu.Lock()
		}
		if u.rxClosed {
			u.rxMu.Unlock()
			return
		}
		u.rxMu.Unlock()

		n, addr, err := u.pc.ReadFrom(buf)
		if err != nil {
			u.rxMu.Lock()
			closed := u.rxClosed
			u.rxErr = err
			u.rxMu.Unlock()
			if !closed {
				C.cw_call_ready(u.fn, u.user, C.CW_EVENT_READ|C.CW_EVENT_CLOSE)
			}
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		addrStr := ""
		if addr != nil {
			addrStr = addr.String()
		}
		u.rxMu.Lock()
		closed := u.rxClosed
		if !closed {
			u.rxQueue = append(u.rxQueue, udpPacket{data: pkt, addr: addrStr})
		}
		u.rxMu.Unlock()
		if !closed {
			C.cw_call_ready(u.fn, u.user, C.CW_EVENT_READ)
		}
	}
}

func getUDP(id int64) *udpEntry {
	udpsMu.RLock()
	u := udps[id]
	udpsMu.RUnlock()
	return u
}

//export cw_udp_recv
func cw_udp_recv(
	udpID C.int64_t,
	out *C.uint8_t,
	outCap C.size_t,
	addrBuf *C.char,
	addrCap C.size_t,
	addrLen *C.size_t,
) C.int64_t {
	u := getUDP(int64(udpID))
	if u == nil {
		return C.CW_IO_CLOSED
	}
	u.rxMu.Lock()
	defer u.rxMu.Unlock()
	if len(u.rxQueue) > 0 {
		wasFull := len(u.rxQueue) >= udpQueueCap
		pkt := u.rxQueue[0]
		copy(u.rxQueue, u.rxQueue[1:])
		u.rxQueue[len(u.rxQueue)-1] = udpPacket{}
		u.rxQueue = u.rxQueue[:len(u.rxQueue)-1]
		if wasFull && len(u.rxQueue) < udpQueueCap {
			select {
			case u.rxSpace <- struct{}{}:
			default:
			}
		}
		var n int
		if out != nil && outCap > 0 {
			dst := unsafe.Slice((*byte)(unsafe.Pointer(out)), int(outCap))
			n = copy(dst, pkt.data)
		}
		if addrBuf != nil && addrLen != nil && addrCap > 0 {
			aDst := unsafe.Slice((*byte)(unsafe.Pointer(addrBuf)), int(addrCap))
			aN := copy(aDst, pkt.addr)
			*addrLen = C.size_t(aN)
		}
		return C.int64_t(n)
	}
	if u.rxClosed {
		return C.CW_IO_CLOSED
	}
	if u.rxErr != nil {
		return C.CW_IO_FAILED
	}
	return C.CW_IO_AGAIN
}

type rawAddr string

func (r rawAddr) Network() string { return "udp" }
func (r rawAddr) String() string  { return string(r) }

//export cw_udp_send
func cw_udp_send(
	udpID C.int64_t,
	data *C.uint8_t,
	dataLen C.size_t,
	addrPtr *C.char,
	addrLen C.size_t,
) C.int64_t {
	u := getUDP(int64(udpID))
	if u == nil {
		return C.CW_IO_CLOSED
	}
	dst := cStringBytes(addrPtr, addrLen)
	var payload []byte
	if dataLen > 0 && data != nil {
		payload = C.GoBytes(unsafe.Pointer(data), C.int(dataLen))
	}
	var target net.Addr
	if ap, err := netip.ParseAddrPort(dst); err == nil {
		target = net.UDPAddrFromAddrPort(ap)
	} else {
		target = rawAddr(dst)
	}
	n, err := u.pc.WriteTo(payload, target)
	if err != nil {
		return C.CW_IO_FAILED
	}
	return C.int64_t(n)
}

//export cw_udp_close
func cw_udp_close(udpID C.int64_t) {
	id := int64(udpID)
	udpsMu.Lock()
	u := udps[id]
	delete(udps, id)
	udpsMu.Unlock()
	if u != nil {
		u.closeOnce.Do(func() {
			u.rxMu.Lock()
			u.rxClosed = true
			u.rxMu.Unlock()
			select {
			case u.rxSpace <- struct{}{}:
			default:
			}
			_ = u.pc.Close()
		})
	}
}
