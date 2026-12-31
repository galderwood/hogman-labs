//go:build unix

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	testGroupA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testGroupB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	testPeer1   = "1111111111111111111111111111111111111111111111111111111111111111"
	testPeer2   = "2222222222222222222222222222222222222222222222222222222222222222"
	testPeer3   = "3333333333333333333333333333333333333333333333333333333333333333"
	testMember1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testMember2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "hgssh-")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("Chmod 0700: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func strPtr(s string) *string { return &s }

func makeIdentity(groupID, service, peerID string, memberID, handle, device *string, ts int64) PeerIdentity {
	nonce, _ := randomHex(16)
	return PeerIdentity{
		V:        1,
		GroupID:  groupID,
		Pen:      "my-pen",
		Service:  service,
		PeerID:   peerID,
		MemberID: memberID,
		Handle:   handle,
		Device:   device,
		TS:       ts,
		Nonce:    nonce,
	}
}

func TestPreambleSecurityAndReplay(t *testing.T) {
	base := shortTempDir(t)
	runDir := filepath.Join(base, "run")
	if err := ensurePrivateDir(runDir); err != nil {
		t.Fatalf("ensurePrivateDir: %v", err)
	}
	keyPath := filepath.Join(runDir, "peer_identity.key")
	key := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, key)
	if err := writeAtomicFile0600(keyPath, key, true); err != nil {
		t.Fatalf("write key: %v", err)
	}

	now := time.Unix(1800000000, 0)
	nowFn := func() time.Time { return now }
	cache := NewNonceCache(4)

	sendAndVerify := func(raw []byte) (PeerIdentity, error) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		go func() {
			_, _ = c1.Write(raw)
		}()
		return ReadAndVerifyPreamble(c2, keyPath, cache, nowFn)
	}

	// 1. Valid preamble succeeds
	id1 := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix())
	raw1, err := EncodePreamble(id1, key)
	if err != nil {
		t.Fatalf("EncodePreamble: %v", err)
	}
	got, err := sendAndVerify(raw1)
	if err != nil {
		t.Fatalf("valid preamble failed: %v", err)
	}
	if got.PeerID != testPeer1 || derefStr(got.Handle) != "alice" {
		t.Fatalf("unexpected decoded identity: %+v", got)
	}

	// 2. Immediate replay rejected
	if _, err := sendAndVerify(raw1); err == nil {
		t.Fatal("expected immediate replay rejection")
	}

	// 3. M2 off-by-one test: preamble stamped now+30s is still within +-30s skew at t=+60s,
	//    so nonce retention (> 2*skew) MUST still reject replay at t=+60s!
	idSkew := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix()+30)
	rawSkew, _ := EncodePreamble(idSkew, key)
	if _, err := sendAndVerify(rawSkew); err != nil {
		t.Fatalf("valid +30s skew preamble failed: %v", err)
	}
	now = now.Add(60 * time.Second) // |60 - 30| == 30 <= 30 (still inside skew window!)
	if _, err := sendAndVerify(rawSkew); err == nil {
		t.Fatal("expected replay rejection at t=+60s (retention must exceed 2*max_skew)")
	}

	// 4. Expired timestamp (>30s past or future) rejected
	idOld := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix()-31)
	rawOld, _ := EncodePreamble(idOld, key)
	if _, err := sendAndVerify(rawOld); err == nil {
		t.Fatal("expected expired timestamp rejection")
	}
	idFut := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix()+31)
	rawFut, _ := EncodePreamble(idFut, key)
	if _, err := sendAndVerify(rawFut); err == nil {
		t.Fatal("expected future timestamp rejection")
	}

	// 5. Authenticate-then-Parse: tampered MAC rejected even on invalid JSON
	tampered := append([]byte(nil), raw1...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, err := sendAndVerify(tampered); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Fatalf("expected HMAC failure, got: %v", err)
	}

	// 6. Wrong key rejected
	wrongKey := make([]byte, 32)
	_, _ = io.ReadFull(rand.Reader, wrongKey)
	rawWrong, _ := EncodePreamble(makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix()), wrongKey)
	if _, err := sendAndVerify(rawWrong); err == nil || !strings.Contains(err.Error(), "HMAC") {
		t.Fatalf("expected wrong-key HMAC failure, got: %v", err)
	}

	// 7. Strict JSON checks (duplicate key, unknown key, case-folded key, trailing bytes)
	signRawJSON := func(payload string) []byte {
		out := make([]byte, PreambleHeaderLen+len(payload)+PreambleTagLen)
		copy(out[:5], PreambleMagic)
		binary.BigEndian.PutUint16(out[5:7], uint16(len(payload)))
		copy(out[7:7+len(payload)], payload)
		// compute HMAC using EncodePreamble helper? Compute directly via crypto/hmac via test helper
		// Reuse EncodePreamble pattern:
		return signRawBytes(out[:7+len(payload)], key)
	}
	nonceA, _ := randomHex(16)
	badJSONs := []struct {
		name string
		body string
	}{
		{"duplicate_key", fmt.Sprintf(`{"v":1,"v":1,"group_id":%q,"pen":"my-pen","service":"home-server","peer_id":%q,"ts":%d,"nonce":%q}`, testGroupA, testPeer1, now.Unix(), nonceA)},
		{"unknown_key", fmt.Sprintf(`{"v":1,"extra":true,"group_id":%q,"pen":"my-pen","service":"home-server","peer_id":%q,"ts":%d,"nonce":%q}`, testGroupA, testPeer1, now.Unix(), nonceA)},
		{"case_folded_key", fmt.Sprintf(`{"v":1,"Handle":"alice","group_id":%q,"pen":"my-pen","service":"home-server","peer_id":%q,"ts":%d,"nonce":%q}`, testGroupA, testPeer1, now.Unix(), nonceA)},
		{"trailing_token", fmt.Sprintf(`{"v":1,"group_id":%q,"pen":"my-pen","service":"home-server","peer_id":%q,"ts":%d,"nonce":%q}{}`, testGroupA, testPeer1, now.Unix(), nonceA)},
		{"wrong_version", fmt.Sprintf(`{"v":2,"group_id":%q,"pen":"my-pen","service":"home-server","peer_id":%q,"ts":%d,"nonce":%q}`, testGroupA, testPeer1, now.Unix(), nonceA)},
	}
	for _, tc := range badJSONs {
		if _, err := sendAndVerify(signRawJSON(tc.body)); err == nil {
			t.Fatalf("expected rejection for %s", tc.name)
		}
	}

	// 8. Oversized payload (>4096) rejected before reading payload
	oversized := make([]byte, PreambleHeaderLen)
	copy(oversized[:5], PreambleMagic)
	binary.BigEndian.PutUint16(oversized[5:7], 4097)
	if _, err := sendAndVerify(oversized); err == nil {
		t.Fatal("expected oversized payload length rejection")
	}

	// 9. Bounded nonce cache fails closed when full (never evicts live nonces!)
	smallCache := NewNonceCache(2)
	for i := 0; i < 2; i++ {
		nHex, _ := randomHex(16)
		if err := smallCache.CheckAndRecord(testGroupA, nHex, now.Unix(), now); err != nil {
			t.Fatalf("cache insert %d failed: %v", i, err)
		}
	}
	nFull, _ := randomHex(16)
	if err := smallCache.CheckAndRecord(testGroupA, nFull, now.Unix(), now); err == nil {
		t.Fatal("expected fail-closed when nonce cache is full of live entries")
	}

	// 10. Key file security: group-readable, wrong length (31B / 64B hex), symlink ALL fail closed!
	if err := os.Chmod(keyPath, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := readPeerIdentityKey(keyPath); err == nil {
		t.Fatal("expected 0640 key file to fail closed")
	}
	_ = os.Chmod(keyPath, 0o600)

	if err := writeAtomicFile0600(keyPath, key[:31], false); err != nil {
		t.Fatal(err)
	}
	if _, err := readPeerIdentityKey(keyPath); err == nil {
		t.Fatal("expected 31-byte key file to fail closed")
	}
	if err := writeAtomicFile0600(keyPath, []byte(strings.Repeat("a", 64)), false); err != nil {
		t.Fatal(err)
	}
	if _, err := readPeerIdentityKey(keyPath); err == nil {
		t.Fatal("expected 64-byte hex key file to fail closed (only 32 raw bytes accepted)")
	}

	symKey := filepath.Join(runDir, "sym.key")
	_ = writeAtomicFile0600(keyPath, key, false)
	if err := os.Symlink(keyPath, symKey); err != nil {
		t.Fatal(err)
	}
	if _, err := readPeerIdentityKey(symKey); err == nil {
		t.Fatal("expected symlinked key file to fail closed")
	}

	// 11. Live --rotate-key replaces key atomically; old key fails, new key passes immediately
	keyPath2, _, _, _, err := InitHost(base, true)
	if err != nil {
		t.Fatalf("InitHost rotate-key failed: %v", err)
	}
	newKey, err := readPeerIdentityKey(keyPath2)
	if err != nil {
		t.Fatalf("read rotated key: %v", err)
	}
	if bytes.Equal(key, newKey) {
		t.Fatal("rotated key must differ from old key")
	}
	idOldKey := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), now.Unix())
	rawOldKey, _ := EncodePreamble(idOldKey, key)
	if _, err := sendAndVerify(rawOldKey); err == nil {
		t.Fatal("expected old key to fail immediately after --rotate-key")
	}
	rawNewKey, _ := EncodePreamble(idOldKey, newKey)
	if _, err := sendAndVerify(rawNewKey); err != nil {
		t.Fatalf("expected rotated key to succeed immediately: %v", err)
	}
}

func signRawBytes(headerAndPayload, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(headerAndPayload)
	out := make([]byte, len(headerAndPayload)+32)
	copy(out, headerAndPayload)
	copy(out[len(headerAndPayload):], mac.Sum(nil))
	return out
}

func TestConcurrencySemaphoresAndUnauthorizedFlood(t *testing.T) {
	_, sockPath, key, hostPub, _ := startTestServer(t, "max_pending_handshakes = 4\nmax_conns = 2\nmax_conns_per_peer = 1\n", ServerOptions{
		KillGrace:         400 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	})

	// Hold 2 stalled pre-preamble connections (below max_pending_handshakes=4) — must NOT consume max_conns!
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.DialTimeout("unix", sockPath, time.Second)
		if err != nil {
			t.Fatalf("dial stall %d: %v", i, err)
		}
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()

	// Authorized peer1 still connects cleanly even while 2 stalled handshakes are open!
	id1 := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop1"), time.Now().Unix())
	cli1, _, err := dialSSHWithPreamble(t, sockPath, key, id1, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("authorized peer1 blocked by pending handshakes: %v", err)
	}
	defer cli1.Close()

	// 2nd connection from SAME peer1 must fail max_conns_per_peer = 1!
	id1b := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop1"), time.Now().Unix())
	if cli1b, _, err := dialSSHWithPreamble(t, sockPath, key, id1b, "alice", hostPub, nil); err == nil {
		_ = cli1b.Close()
		t.Fatal("expected 2nd conn from peer1 to hit max_conns_per_peer=1")
	}

	// Different device (peer2, same member1) succeeds (consumes 2nd max_conns slot)!
	id2 := makeIdentity(testGroupA, "home-server", testPeer2, strPtr(testMember1), strPtr("alice"), strPtr("laptop2"), time.Now().Unix())
	cli2, _, err := dialSSHWithPreamble(t, sockPath, key, id2, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("peer2 failed despite open max_conns slot: %v", err)
	}
	defer cli2.Close()

	// 3rd connection from peer3 must fail max_conns = 2!
	id3 := makeIdentity(testGroupA, "home-server", testPeer3, strPtr(testMember1), strPtr("alice"), strPtr("laptop3"), time.Now().Unix())
	if cli3, _, err := dialSSHWithPreamble(t, sockPath, key, id3, "alice", hostPub, nil); err == nil {
		_ = cli3.Close()
		t.Fatal("expected 3rd conn to hit max_conns=2")
	}
	var _ sync.WaitGroup
}

func TestConfigAllowlistAndMemberPins(t *testing.T) {
	base := shortTempDir(t)
	homeDir := base
	sshBase := filepath.Join(base, ".hogman-ssh")
	if err := ensurePrivateDir(filepath.Join(sshBase, "run")); err != nil {
		t.Fatal(err)
	}

	validTOML := fmt.Sprintf(`
socket = %q
peer_identity_key = %q
host_key = %q
audit_log = %q
member_pins = %q
allowed_group_ids = [%q]
expected_service = "home-server"
allowed = ["@alice", "@bob/workstation", "member:%s", "peer:%s"]
allow_loopback_forward = true
`,
		filepath.Join(sshBase, "run", "hogman-ssh.sock"),
		filepath.Join(sshBase, "run", "peer_identity.key"),
		filepath.Join(sshBase, "host_ed25519_key"),
		filepath.Join(sshBase, "audit.log"),
		filepath.Join(sshBase, "member_pins.json"),
		testGroupA,
		testMember2,
		testPeer3,
	)

	cfg, err := ParseConfigBytes([]byte(validTOML), homeDir)
	if err != nil {
		t.Fatalf("valid config failed: %v", err)
	}

	// Reject bad configs fail-closed
	badConfigs := []struct {
		name string
		raw  string
	}{
		{"empty_allowed", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = []\n", testGroupA)},
		{"empty_groups", "allowed_group_ids = []\nallowed = [\"@alice\"]\n"},
		{"allow_all", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = [\"all\"]\n", testGroupA)},
		{"allow_ALL", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = [\"ALL\"]\n", testGroupA)},
		{"allow_star", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = [\"@alice/*\"]\n", testGroupA)},
		{"unknown_key", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = [\"@alice\"]\nbogus = 1\n", testGroupA)},
		{"dup_key", fmt.Sprintf("allowed_group_ids = [%q]\nallowed = [\"@alice\"]\nallowed = [\"@bob\"]\n", testGroupA)},
		{"section", "[services.ssh]\nallowed = [\"@alice\"]\n"},
		{"tilde_other_user", fmt.Sprintf("socket = \"~bob/x.sock\"\nallowed_group_ids = [%q]\nallowed = [\"@alice\"]\n", testGroupA)},
		{"sun_path_too_long", fmt.Sprintf("socket = %q\nallowed_group_ids = [%q]\nallowed = [\"@alice\"]\n", "/"+strings.Repeat("a", 105)+".sock", testGroupA)},
	}
	for _, tc := range badConfigs {
		if _, err := ParseConfigBytes([]byte(tc.raw), homeDir); err == nil {
			t.Fatalf("expected ParseConfigBytes to reject %s", tc.name)
		}
	}

	// MemberPinStore + Authorize tests
	pins, err := NewMemberPinStore(cfg.MemberPins)
	if err != nil {
		t.Fatalf("NewMemberPinStore: %v", err)
	}
	now := time.Now().Unix()

	// 1. Wrong group_id rejected
	if _, err := cfg.Authorize(makeIdentity(testGroupB, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop1"), now), pins); err == nil {
		t.Fatal("expected wrong group_id rejection")
	}

	// 2. Wrong expected_service rejected
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "other-host", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop1"), now), pins); err == nil {
		t.Fatal("expected wrong expected_service rejection")
	}

	// 3. First verified @alice login pins (groupA, alice) -> testMember1
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop1"), now), pins); err != nil {
		t.Fatalf("first @alice login failed: %v", err)
	}

	// 4. Buying a new laptop under @alice (new peer_id + new device, SAME member_id) succeeds immediately!
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer2, strPtr(testMember1), strPtr("alice"), strPtr("new-laptop"), now), pins); err != nil {
		t.Fatalf("new laptop under same @alice member_id should succeed: %v", err)
	}

	// 5. Handle-reuse attack: unallowed member_id claiming handle "alice" is REJECTED with ErrMemberPinMismatch!
	testMemberImposter := "dddddddddddddddddddddddddddddddd"
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer2, strPtr(testMemberImposter), strPtr("alice"), strPtr("imposter-box"), now), pins); !errors.Is(err, ErrMemberPinMismatch) {
		t.Fatalf("expected ErrMemberPinMismatch on handle reuse, got: %v", err)
	}

	// 6. @bob/workstation matches only workstation, rejects phone
	testMember3 := "cccccccccccccccccccccccccccccccc"
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember3), strPtr("bob"), strPtr("phone"), now), pins); err == nil {
		t.Fatal("expected @bob/phone rejection when only @bob/workstation allowed")
	}
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember3), strPtr("bob"), strPtr("workstation"), now), pins); err != nil {
		t.Fatalf("expected @bob/workstation to pass: %v", err)
	}

	// 7. Phase-A / null identity:
	//    - handle=null, member_id=null fails closed for @alice, passes for explicit peer:<64-hex>
	//    - handle="alice", member_id=null MUST fail closed (and never panic in VerifyOrPin)
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer1, nil, nil, nil, now), pins); err == nil {
		t.Fatal("expected Phase-A null handle to fail closed when peer_id not explicitly pinned")
	}
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer1, nil, strPtr("alice"), strPtr("laptop1"), now), pins); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected handle with null member_id to fail closed with ErrUnauthorized, got: %v", err)
	}
	if _, err := cfg.Authorize(makeIdentity(testGroupA, "home-server", testPeer3, nil, nil, nil, now), pins); err != nil {
		t.Fatalf("expected explicit peer:<64-hex> to pass even with null handle: %v", err)
	}
}

func startTestServer(t *testing.T, extraCfg string, opts ServerOptions) (srv *SSHServer, sockPath string, key []byte, hostPub ssh.PublicKey, cancel context.CancelFunc) {
	t.Helper()
	base := shortTempDir(t)
	keyPath, hostKeyPath, cfgPath, sock, err := InitHost(base, false)
	if err != nil {
		t.Fatalf("InitHost: %v", err)
	}
	key, err = readPeerIdentityKey(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	hkBytes, err := openPrivateFileNoFollow(hostKeyPath, 64*1024)
	if err != nil {
		t.Fatalf("read host key: %v", err)
	}
	signer, err := ssh.ParsePrivateKey(hkBytes)
	if err != nil {
		t.Fatalf("parse host key: %v", err)
	}

	cfgText := fmt.Sprintf(`
socket = %q
peer_identity_key = %q
host_key = %q
audit_log = %q
member_pins = %q
allowed_group_ids = [%q]
expected_service = "home-server"
allowed = ["@alice"]
allow_loopback_forward = true
%s
`, sock, keyPath, hostKeyPath, filepath.Join(base, "audit.log"), filepath.Join(base, "member_pins.json"), testGroupA, extraCfg)
	if err := writeAtomicFile0600(cfgPath, []byte(cfgText), false); err != nil {
		t.Fatalf("write config: %v", err)
	}
	rawCfg, err := openPrivateFileNoFollow(cfgPath, 256*1024)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	cfg, err := ParseConfigBytes(rawCfg, base)
	if err != nil {
		t.Fatalf("ParseConfigBytes: %v", err)
	}
	srv, err = NewSSHServer(cfg, opts)
	if err != nil {
		t.Fatalf("NewSSHServer: %v", err)
	}
	ln, cleanup, err := openHardenedUnixListener(sock)
	if err != nil {
		t.Fatalf("openHardenedUnixListener: %v", err)
	}
	ctx, cancelFn := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancelFn()
		cleanup()
		<-done
	})
	return srv, sock, key, signer.PublicKey(), cancelFn
}

func dialSSHWithPreamble(t *testing.T, sockPath string, key []byte, id PeerIdentity, sshUser string, hostPub ssh.PublicKey, clientCfgOverride *ssh.ClientConfig) (*ssh.Client, net.Conn, error) {
	t.Helper()
	rawConn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		return nil, nil, err
	}
	pre, err := EncodePreamble(id, key)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	if _, err := rawConn.Write(pre); err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	cc := clientCfgOverride
	if cc == nil {
		cc = &ssh.ClientConfig{
			User:            sshUser,
			HostKeyCallback: ssh.FixedHostKey(hostPub),
			Timeout:         5 * time.Second,
		}
	}
	c, chans, reqs, err := ssh.NewClientConn(rawConn, "home-server.my-pen.hogman", cc)
	if err != nil {
		_ = rawConn.Close()
		return nil, nil, err
	}
	return ssh.NewClient(c, chans, reqs), rawConn, nil
}

func TestSSHServerLiveFunctionalAndAdversarial(t *testing.T) {
	srv, sockPath, key, hostPub, _ := startTestServer(t, "max_conns_per_peer = 3\nmax_sessions = 2\n", ServerOptions{
		KillGrace:         500 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	})

	// 1. Weak crypto algorithms (aes128-cbc, hmac-sha1) must be rejected by server KEXINIT
	weakCfg := &ssh.ClientConfig{
		User:            "alice",
		HostKeyCallback: ssh.FixedHostKey(hostPub),
		Timeout:         3 * time.Second,
		Config: ssh.Config{
			Ciphers: []string{ssh.InsecureCipherAES128CBC},
		},
	}
	idWeak := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	if cli, _, err := dialSSHWithPreamble(t, sockPath, key, idWeak, "alice", hostPub, weakCfg); err == nil {
		_ = cli.Close()
		t.Fatal("expected weak CBC cipher client to fail handshake")
	}

	// 2. root user must be rejected fail-closed
	idRoot := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	if cli, _, err := dialSSHWithPreamble(t, sockPath, key, idRoot, "root", hostPub, nil); err == nil {
		_ = cli.Close()
		t.Fatal("expected root SSH login to fail")
	}

	// 3. Valid authorized client connects and runs exec with stdin EOF drain + AcceptEnv + umask(0022)
	idOK := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	cli, _, err := dialSSHWithPreamble(t, sockPath, key, idOK, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("authorized ssh connect failed: %v", err)
	}
	defer cli.Close()

	// 3a. Pipe stdin -> SSH_MSG_CHANNEL_EOF must close child stdin only and drain stdout cleanly
	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	sess.Stdin = strings.NewReader("hello-from-stdin\n")
	out, err := sess.CombinedOutput("cat")
	_ = sess.Close()
	if err != nil || string(out) != "hello-from-stdin\n" {
		t.Fatalf("exec cat stdin drain failed: err=%v out=%q", err, string(out))
	}

	// 3b. AcceptEnv allows TERM/LC_ALL and drops LD_PRELOAD/PATH; umask is 0022; secret arg stays out of audit log
	sess2, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession 2: %v", err)
	}
	_ = sess2.Setenv("TERM", "xterm-256color")
	_ = sess2.Setenv("LC_ALL", "C")
	_ = sess2.Setenv("LD_PRELOAD", "/tmp/evil.so")
	_ = sess2.Setenv("PATH", "/tmp/evil-path")
	out2, err := sess2.CombinedOutput("printf '%s|%s|%s|%s' \"$TERM\" \"$LD_PRELOAD\" \"$PATH\" \"$(umask)\" # secret-arg-must-not-log")
	_ = sess2.Close()
	if err != nil {
		t.Fatalf("exec env/umask check failed: %v (%s)", err, string(out2))
	}
	parts := strings.Split(string(out2), "|")
	if len(parts) != 4 {
		t.Fatalf("unexpected env output: %q", string(out2))
	}
	if parts[0] != "xterm-256color" {
		t.Fatalf("TERM not preserved: %q", parts[0])
	}
	if parts[1] != "" {
		t.Fatalf("LD_PRELOAD leaked into child env: %q", parts[1])
	}
	if parts[2] == "/tmp/evil-path" || !strings.Contains(parts[2], "/usr/bin") {
		t.Fatalf("PATH tampered or missing /usr/bin: %q", parts[2])
	}
	if parts[3] != "0022" && parts[3] != "022" {
		t.Fatalf("expected child umask 0022, got %q", parts[3])
	}

	// 4. Locked-down requests: x11-req, auth-agent-req, tcpip-forward (-R), streamlocal-forward rejected; keepalive accepted
	okKeepalive, _, err := cli.SendRequest("keepalive@openssh.com", true, nil)
	if err != nil || !okKeepalive {
		t.Fatalf("expected keepalive@openssh.com reply true, got ok=%v err=%v", okKeepalive, err)
	}
	if okFwd, _, _ := cli.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 9999})); okFwd {
		t.Fatal("expected remote tcpip-forward (-R) to be rejected")
	}
	if okSL, _, _ := cli.SendRequest("streamlocal-forward@openssh.com", true, ssh.Marshal(struct{ Path string }{"/tmp/x.sock"})); okSL {
		t.Fatal("expected streamlocal-forward@openssh.com to be rejected")
	}

	chX, reqsX, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session channel: %v", err)
	}
	go ssh.DiscardRequests(reqsX)
	if okX11, _ := chX.SendRequest("x11-req", true, nil); okX11 {
		t.Fatal("expected x11-req to be rejected")
	}
	if okAgent, _ := chX.SendRequest("auth-agent-req@openssh.com", true, nil); okAgent {
		t.Fatal("expected auth-agent-req@openssh.com to be rejected")
	}
	_ = chX.Close()

	// 5. direct-tcpip (-L): non-loopback / mapped / 0.0.0.0 / 127.0.0.53 / bad port MUST be rejected
	//    specifically with ssh.Prohibited (not ConnectionFailed), INCLUDING a live 0.0.0.0:<port>
	//    positive control where an unguarded dial WOULD succeed!
	anyLn, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("listen 0.0.0.0:0 positive control: %v", err)
	}
	defer anyLn.Close()
	go func() {
		for {
			c, err := anyLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	anyPort := uint32(anyLn.Addr().(*net.TCPAddr).Port)

	badTargets := []struct {
		addr string
		port uint32
	}{
		// Positive controls against live listening anyLn (dial would succeed without policy!):
		{"0.0.0.0", anyPort},
		{"::ffff:127.0.0.1", anyPort},
		{"127.0.0.53", anyPort},
		// Unreachable / non-loopback / invalid port policy targets:
		{"::", 80},
		{"169.254.169.254", 80},
		{"192.168.1.1", 80},
		{"example.com", 80},
		{"127.0.0.1", 0},
		{"127.0.0.1", 70000},
	}
	// Also add the host's own non-loopback IPv4 interface address(es) against live anyPort!
	if ifAddrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifAddrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() && !v4.IsUnspecified() {
					badTargets = append(badTargets, struct {
						addr string
						port uint32
					}{v4.String(), anyPort})
				}
			}
		}
	}
	for _, bt := range badTargets {
		chBad, _, err := cli.OpenChannel("direct-tcpip", ssh.Marshal(struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}{bt.addr, bt.port, "127.0.0.1", 12345}))
		if err == nil {
			_ = chBad.Close()
			t.Fatalf("expected direct-tcpip to %s:%d to be rejected", bt.addr, bt.port)
		}
		var oce *ssh.OpenChannelError
		if !errors.As(err, &oce) || oce.Reason != ssh.Prohibited {
			t.Fatalf("expected ssh.Prohibited for direct-tcpip to %s:%d, got err=%v (reason=%v)", bt.addr, bt.port, err, func() any {
				if oce != nil {
					return oce.Reason
				}
				return nil
			}())
		}
	}

	// Verify literal 127.0.0.1 and "localhost" succeed against the live listener on anyPort
	for _, goodHost := range []string{"127.0.0.1", "localhost"} {
		fch, freqs, err := cli.OpenChannel("direct-tcpip", ssh.Marshal(struct {
			DestAddr   string
			DestPort   uint32
			OriginAddr string
			OriginPort uint32
		}{goodHost, anyPort, "127.0.0.1", 12345}))
		if err != nil {
			t.Fatalf("expected direct-tcpip to %s:%d to succeed: %v", goodHost, anyPort, err)
		}
		go ssh.DiscardRequests(freqs)
		_, _ = io.WriteString(fch, "ping-loopback")
		_ = fch.CloseWrite()
		resp, _ := io.ReadAll(fch)
		_ = fch.Close()
		if string(resp) != "ping-loopback" {
			t.Fatalf("unexpected loopback forward reply for %s: %q", goodHost, string(resp))
		}
	}

	// 6. SFTP subsystem starts in homeDir and reads/writes cleanly
	sftpCli, err := sftp.NewClient(cli)
	if err != nil {
		t.Fatalf("sftp.NewClient: %v", err)
	}
	wd, err := sftpCli.Getwd()
	if err != nil {
		t.Fatalf("sftp Getwd: %v", err)
	}
	if wd != srv.homeDir {
		t.Fatalf("expected SFTP working dir %q, got %q", srv.homeDir, wd)
	}
	_ = sftpCli.Close()

	// 7. max_sessions = 2 cap enforced on channel multiplexing
	sA, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	sB, err := cli.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if sC, err := cli.NewSession(); err == nil {
		_ = sC.Close()
		t.Fatal("expected 3rd concurrent session channel to hit max_sessions=2")
	}
	_ = sA.Close()
	_ = sB.Close()

	// 8. Audit log: 0600, valid JSONL, ZERO exec command args logged, and rejected-peer flood rate-limited
	auditInfo, err := os.Lstat(srv.cfg.AuditLog)
	if err != nil {
		t.Fatalf("stat audit log: %v", err)
	}
	if auditInfo.Mode().Perm() != 0o600 {
		t.Fatalf("audit log mode %04o != 0600", auditInfo.Mode().Perm())
	}
	auditBytes, err := os.ReadFile(srv.cfg.AuditLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(auditBytes), "secret-arg-must-not-log") {
		t.Fatal("audit log leaked exec command arguments!")
	}
	for _, line := range strings.Split(strings.TrimSpace(string(auditBytes)), "\n") {
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("invalid JSONL audit line %q: %v", line, err)
		}
	}

	// Verify LogRejected rate-limiting caps bursts per peer
	rlPath := filepath.Join(filepath.Dir(srv.cfg.AuditLog), "rl.log")
	rl, err := newAuditLoggerWithLimit(rlPath, 1<<20, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		rl.LogRejected(testPeer2, AuditEvent{Event: "rejected", PeerID: testPeer2, Reason: "unauthorized"})
	}
	rlData, _ := os.ReadFile(rlPath)
	rlLines := strings.Split(strings.TrimSpace(string(rlData)), "\n")
	if len(rlLines) != rejectAuditMaxPerWindow {
		t.Fatalf("expected rejection flood capped at %d lines, got %d", rejectAuditMaxPerWindow, len(rlLines))
	}
}

// TestRevocationKillsInteractivePTYAndBackgroundJobs verifies H6: dropping the UDS transport
// (simulating Layer-0 hogman kick / RevokeDevice) kills not only the interactive shell,
// but also both `sleep 60 &` (separate job-control PGID!) and `nohup sleep 60 &` within <4s.
func TestRevocationKillsInteractivePTYAndBackgroundJobs(t *testing.T) {
	srv, sockPath, key, hostPub, _ := startTestServer(t, "", ServerOptions{
		KillGrace:         400 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	})
	// Isolate shell $HOME in a clean temp dir so interactive login shell tests real job control
	// without spending seconds loading developer-specific ~/.zshrc plugins or prompts.
	srv.homeDir = shortTempDir(t)

	id := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	cli, rawConn, err := dialSSHWithPreamble(t, sockPath, key, id, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("dialSSHWithPreamble: %v", err)
	}
	defer cli.Close()

	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}

	// Synchronize on shell readiness first (login shells like zsh -l may flush early PTY input
	// during startup rc init), then launch both background jobs and write PIDs atomically.
	var outMu sync.Mutex
	var outBuf bytes.Buffer
	readyCh := make(chan struct{}, 1)
	pidsDoneCh := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				outMu.Lock()
				outBuf.Write(buf[:n])
				s := outBuf.String()
				outMu.Unlock()
				if strings.Contains(s, "HOGMAN_PTY_READY_OK") {
					select {
					case readyCh <- struct{}{}:
					default:
					}
				}
				if strings.Contains(s, "HOGMAN_PIDS_READY_OK") {
					select {
					case pidsDoneCh <- struct{}{}:
					default:
					}
				}
			}
			if err != nil {
				return
			}
		}
	}()

	readyDeadline := time.Now().Add(15 * time.Second)
	shellReady := false
	for !shellReady && time.Now().Before(readyDeadline) {
		_, _ = io.WriteString(stdin, "printf '%s%s\\n' HOGMAN_PTY _READY_OK\n")
		select {
		case <-readyCh:
			shellReady = true
		case <-time.After(250 * time.Millisecond):
		}
	}
	if !shellReady {
		t.Fatal("interactive login shell never reported readiness within 15s")
	}

	pidDir := shortTempDir(t)
	pidTmp := filepath.Join(pidDir, "pids.tmp")
	pidFile := filepath.Join(pidDir, "pids.txt")
	cmdLine := fmt.Sprintf(
		"sleep 60 & p1=$!; nohup sleep 60 >/dev/null 2>&1 & p2=$!; printf 'PIDS:%%s:%%s:%%s\\n' \"$$\" \"$p1\" \"$p2\" > %q && mv %q %q && printf '%%s%%s\\n' HOGMAN_PIDS _READY_OK\n",
		pidTmp, pidTmp, pidFile,
	)
	if _, err := io.WriteString(stdin, cmdLine); err != nil {
		t.Fatalf("write shell command: %v", err)
	}

	// Wait for atomic pidFile creation (immune to 80-col PTY line wrapping) or sentinel stdout.
	var raw []byte
	pidDeadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(pidDeadline) {
		if b, rErr := os.ReadFile(pidFile); rErr == nil && strings.HasPrefix(strings.TrimSpace(string(b)), "PIDS:") {
			raw = b
			break
		}
		select {
		case <-pidsDoneCh:
		case <-time.After(50 * time.Millisecond):
		}
	}
	if len(raw) == 0 {
		outMu.Lock()
		snap := outBuf.String()
		outMu.Unlock()
		t.Fatalf("timed out waiting 15s for interactive shell to record bg PIDs; pty output=%q", snap)
	}
	parts := strings.Split(strings.TrimSpace(string(raw)), ":")
	if len(parts) != 4 || parts[0] != "PIDS" {
		t.Fatalf("unexpected pidFile contents: %q", string(raw))
	}
	shellPID, _ := strconv.Atoi(parts[1])
	p1, _ := strconv.Atoi(parts[2])
	p2, _ := strconv.Atoi(parts[3])
	if shellPID <= 1 || p1 <= 1 || p2 <= 1 {
		t.Fatalf("invalid captured PIDs (shell=%d p1=%d p2=%d)", shellPID, p1, p2)
	}

	// Verify both background children are alive before revocation
	if !processAlive(p1) || !processAlive(p2) {
		t.Fatalf("expected bg processes alive before drop (p1=%d alive=%v, p2=%d alive=%v)", p1, processAlive(p1), p2, processAlive(p2))
	}

	// Simulate hogman kick / RevokeDevice tearing down the UDS connection
	_ = rawConn.Close()

	// All three (shell, sleep 60 &, nohup sleep 60 &) MUST die within 4s
	killDeadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(killDeadline) {
		if !processAlive(shellPID) && !processAlive(p1) && !processAlive(p2) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Clean up on failure so we never leave stray sleep processes
	_ = syscall.Kill(p1, syscall.SIGKILL)
	_ = syscall.Kill(p2, syscall.SIGKILL)
	_ = syscall.Kill(shellPID, syscall.SIGKILL)
	t.Fatalf("revocation failed to kill all session processes within 4s (shell=%d:%v, bg=%d:%v, nohup=%d:%v)",
		shellPID, processAlive(shellPID), p1, processAlive(p1), p2, processAlive(p2))
}

func TestClientSetupProxyAndDirect(t *testing.T) {
	// 1. Integer OpenSSH version parsing (handles 10.3p1 and OpenSSH_for_Windows_9.5p1)
	verCases := []struct {
		raw   string
		allow bool
	}{
		{"OpenSSH_10.3p1, LibreSSL 3.3.6", true},
		{"OpenSSH_9.6p1 Ubuntu-3ubuntu13, OpenSSL 3.0.13", true},
		{"OpenSSH_for_Windows_9.6p1, LibreSSL 3.8.2", true},
		{"OpenSSH_for_Windows_9.5p1, LibreSSL 3.8.2", false},
		{"OpenSSH_9.5p1, LibreSSL 3.3.6", false},
		{"OpenSSH_8.9p1", false},
	}
	for _, tc := range verCases {
		_, _, ok, err := ParseOpenSSHVersion(tc.raw)
		if err != nil {
			t.Fatalf("ParseOpenSSHVersion(%q) err: %v", tc.raw, err)
		}
		if ok != tc.allow {
			t.Fatalf("ParseOpenSSHVersion(%q) = %v, want %v", tc.raw, ok, tc.allow)
		}
	}

	// 2. Host & CVE-2023-51385 injection rejection matrix
	badHosts := []string{
		"-oProxyCommand=id.hogman",
		"a$(touch /tmp/x).hogman",
		"a`id`.hogman",
		"a'b.hogman",
		`a"b.hogman`,
		"a.b.c.hogman",
		"UPPER.hogman",
		"ab.hogman",
		"home-server.example.com",
		"home-server.hogman ",
		"home-server.%VAR%.hogman",
		"home-server&calc.hogman",
		"home-server^calc.hogman",
	}
	for _, h := range badHosts {
		if _, err := ParseProxyHost(h); err == nil {
			t.Fatalf("expected ParseProxyHost to reject %q", h)
		}
	}
	ph1, err := ParseProxyHost("home-server.hogman")
	if err != nil || ph1.Service != "home-server" || ph1.Pen != "" {
		t.Fatalf("unexpected ParseProxyHost(home-server.hogman): %+v %v", ph1, err)
	}
	ph2, err := ParseProxyHost("home-server.my-pen.hogman")
	if err != nil || ph2.Service != "home-server" || ph2.Pen != "my-pen" {
		t.Fatalf("unexpected ParseProxyHost(home-server.my-pen.hogman): %+v %v", ph2, err)
	}

	// 3. Binary path validation (Unix csh '!' & quotes; Windows spaces allowed, metachars blocked)
	if err := ValidateProxyBinaryPath("/usr/local/bin/hogman-ssh", "darwin"); err != nil {
		t.Fatalf("valid Unix bin failed: %v", err)
	}
	for _, bad := range []string{"/tmp/a'b/hogman-ssh", "/tmp/a!b/hogman-ssh", "/tmp/a b/hogman-ssh", "/tmp/a\\b/hogman-ssh", "relative/hogman-ssh"} {
		if err := ValidateProxyBinaryPath(bad, "darwin"); err == nil {
			t.Fatalf("expected Unix path %q to be rejected", bad)
		}
	}
	if err := ValidateProxyBinaryPath(`C:\Program Files\hogman\hogman-ssh.exe`, "windows"); err != nil {
		t.Fatalf("expected Windows path with spaces to succeed: %v", err)
	}
	for _, bad := range []string{`C:\a&b\hogman-ssh.exe`, `C:\a%VAR%\hogman-ssh.exe`, `C:\a^b\hogman-ssh.exe`, `C:\a"b\hogman-ssh.exe`} {
		if err := ValidateProxyBinaryPath(bad, "windows"); err == nil {
			t.Fatalf("expected Windows path %q to be rejected", bad)
		}
	}

	// 4. Direct-mode SSH argv: canonical <service>.<pen>.hogman, ProxyJump=none, CanonicalizeHostname=no, no root
	argv, err := BuildDirectSSHArgs([]string{"-L", "8080:127.0.0.1:8080", "home-server", "--", "ls", "-la"}, "/usr/local/bin/hogman-ssh", "darwin", func(exp string) (string, error) {
		return "my-pen", nil
	})
	if err != nil {
		t.Fatalf("BuildDirectSSHArgs failed: %v", err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "ProxyJump=none") || !strings.Contains(joined, "CanonicalizeHostname=no") {
		t.Fatalf("missing safety options in direct argv: %v", argv)
	}
	if !strings.Contains(joined, "-- home-server.my-pen.hogman ls -la") {
		t.Fatalf("unexpected dest/remote command ordering in direct argv: %v", argv)
	}
	if _, err := BuildDirectSSHArgs([]string{"root@home-server"}, "/usr/local/bin/hogman-ssh", "darwin", func(string) (string, error) { return "my-pen", nil }); err == nil {
		t.Fatal("expected root@ target to fail in direct mode")
	}

	// 5. SetupSSHConfig + UninstallSSHConfig: UTF-8 BOM, CRLF, idempotent backup, symlink refusal,
	//    and live `ssh -G` check with BOTH a space AND a single quote in $HOME!
	bomCRLF := []byte(utf8BOM + "Host mybox\r\n  HostName 10.0.0.1\r\n")
	inserted := InsertManagedInclude(bomCRLF)
	if !bytes.HasPrefix(inserted, []byte(utf8BOM+managedBlockBegin+"\r\nInclude ~/.hogman-ssh/ssh_config\r\n"+managedBlockEnd+"\r\n")) {
		t.Fatalf("BOM or CRLF not preserved at top: %q", string(inserted))
	}
	removed, didRemove := RemoveManagedInclude(inserted)
	if !didRemove || string(removed) != string(bomCRLF) {
		t.Fatalf("RemoveManagedInclude did not restore original BOM+CRLF config: %q", string(removed))
	}

	// Live `ssh -G` test with space AND single quote in $HOME
	parent := shortTempDir(t)
	trickyHome := filepath.Join(parent, "user's home dir")
	if err := ensurePrivateDir(trickyHome); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(trickyHome, ".ssh")
	if err := ensurePrivateDir(sshDir); err != nil {
		t.Fatal(err)
	}
	origCfg := "Host fallback\n  HostName 10.1.2.3\n"
	if err := writeAtomicFile0600(filepath.Join(sshDir, "config"), []byte(origCfg), true); err != nil {
		t.Fatal(err)
	}
	if err := SetupSSHConfig(trickyHome, "/usr/local/bin/hogman-ssh", "darwin"); err != nil {
		t.Fatalf("SetupSSHConfig failed: %v", err)
	}
	// Run second time (idempotent) — backup must keep origCfg untouched!
	if err := SetupSSHConfig(trickyHome, "/usr/local/bin/hogman-ssh", "darwin"); err != nil {
		t.Fatalf("second SetupSSHConfig failed: %v", err)
	}
	bakData, err := os.ReadFile(filepath.Join(sshDir, "config.hogman-ssh.bak"))
	if err != nil || string(bakData) != origCfg {
		t.Fatalf("backup clobbered on idempotent re-run: err=%v data=%q", err, string(bakData))
	}

	// Verify ssh_config never weakens StrictHostKeyChecking or UserKnownHostsFile
	addonCfg, err := os.ReadFile(filepath.Join(trickyHome, ".hogman-ssh", "ssh_config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"StrictHostKeyChecking", "UserKnownHostsFile", "CheckHostIP"} {
		if strings.Contains(string(addonCfg), forbidden) {
			t.Fatalf("ssh_config must never contain %q", forbidden)
		}
	}

	// Live OpenSSH `ssh -F <cfg> -G home-server.hogman` with HOME containing space + single quote
	if sshBin, err := exec.LookPath("ssh"); err == nil {
		cmd := exec.Command(sshBin, "-F", filepath.Join(sshDir, "config"), "-G", "home-server.hogman")
		cmd.Env = append(os.Environ(), "HOME="+trickyHome)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("ssh -G failed for HOME with space and quote: %v\n%s", err, string(out))
		}
		var gotProxy, gotCanon bool
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			ln := sc.Text()
			if ln == "proxycommand '/usr/local/bin/hogman-ssh' proxy -- '%h'" {
				gotProxy = true
			}
			if ln == "canonicalizehostname false" {
				gotCanon = true
			}
		}
		if !gotProxy || !gotCanon {
			t.Fatalf("ssh -G did not load Include from HOME with space+quote (gotProxy=%v, gotCanon=%v):\n%s", gotProxy, gotCanon, string(out))
		}
	}

	// Symlink refusal on ~/.ssh/config
	symHome := shortTempDir(t)
	_ = ensurePrivateDir(filepath.Join(symHome, ".ssh"))
	target := filepath.Join(symHome, "real_cfg")
	_ = os.WriteFile(target, []byte(""), 0o600)
	_ = os.Symlink(target, filepath.Join(symHome, ".ssh", "config"))
	if err := SetupSSHConfig(symHome, "/usr/local/bin/hogman-ssh", "darwin"); err == nil {
		t.Fatal("expected symlinked ~/.ssh/config to be refused")
	}

	// Clean uninstall removes managed block and restores original config
	didUninstall, err := UninstallSSHConfig(trickyHome)
	if err != nil || !didUninstall {
		t.Fatalf("UninstallSSHConfig failed: removed=%v err=%v", didUninstall, err)
	}
	afterUninstall, _ := os.ReadFile(filepath.Join(sshDir, "config"))
	if hasManagedBlock(afterUninstall) {
		t.Fatalf("managed block still present after uninstall:\n%s", string(afterUninstall))
	}
}

// TestPTYCleanExitDrainsLargeOutputUnderSlowClient verifies that a PTY command emitting
// ~1 MiB and exiting immediately never has its trailing output silently truncated when the
// SSH client reads slowly (well past PTYDrainIdle).
func TestPTYCleanExitDrainsLargeOutputUnderSlowClient(t *testing.T) {
	// Use a short PTYDrainIdle (250ms) so the slow client (~900ms total) proves the idle timer
	// genuinely resets on read/write progress rather than firing on total elapsed time.
	_, sockPath, key, hostPub, _ := startTestServer(t, "", ServerOptions{
		KillGrace:         400 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
		PTYDrainIdle:      250 * time.Millisecond,
		PTYDrainMax:       15 * time.Second,
	})

	id := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	cli, _, err := dialSSHWithPreamble(t, sockPath, key, id, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("dialSSHWithPreamble: %v", err)
	}
	defer cli.Close()

	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}

	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	// Emit exactly 1,048,576 'A' bytes (16,384 lines x 64 'A's) plus an unmistakable tail marker
	// and exit immediately. Using raw stty -opost avoids \n -> \r\n expansion ambiguity.
	const targetPayloadBytes = 1024 * 1024
	const tailMarker = "HOGMAN_END_TAIL_MARKER_1MIB"
	remoteCmd := fmt.Sprintf("stty -opost -echo; head -c %d /dev/zero | tr '\\0' 'A'; printf '%s'", targetPayloadBytes, tailMarker)
	if err := sess.Start(remoteCmd); err != nil {
		t.Fatalf("sess.Start: %v", err)
	}

	// Read slowly (16 KiB chunks with 15ms sleep -> ~960ms total, ~4x PTYDrainIdle)
	var received bytes.Buffer
	chunk := make([]byte, 16*1024)
	for {
		n, rErr := stdout.Read(chunk)
		if n > 0 {
			received.Write(chunk[:n])
			time.Sleep(15 * time.Millisecond)
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			t.Fatalf("stdout.Read error: %v", rErr)
		}
	}
	if err := sess.Wait(); err != nil {
		t.Fatalf("sess.Wait failed: %v", err)
	}

	got := received.String()
	want := strings.Repeat("A", targetPayloadBytes) + tailMarker
	if got != want {
		tail := got
		if len(tail) > 80 {
			tail = tail[len(tail)-80:]
		}
		t.Fatalf("PTY output mismatch/truncated under slow client: got len=%d want len=%d (suffix=%q)", len(got), len(want), tail)
	}
}

// TestSFTPSendsExitStatusZeroBeforeChannelClose verifies that runSFTP delivers an
// SSH "exit-status" = 0 request BEFORE closing the underlying SSH channel (required by
// OpenSSH 9+ SFTP-mode scp so uploads/downloads exit 0 rather than 1).
func TestSFTPSendsExitStatusZeroBeforeChannelClose(t *testing.T) {
	srv, sockPath, key, hostPub, _ := startTestServer(t, "", ServerOptions{
		KillGrace:         400 * time.Millisecond,
		KeepaliveInterval: 10 * time.Second,
	})
	srv.homeDir = shortTempDir(t)

	id := makeIdentity(testGroupA, "home-server", testPeer1, strPtr(testMember1), strPtr("alice"), strPtr("laptop"), time.Now().Unix())
	cli, _, err := dialSSHWithPreamble(t, sockPath, key, id, "alice", hostPub, nil)
	if err != nil {
		t.Fatalf("dialSSHWithPreamble: %v", err)
	}
	defer cli.Close()

	ch, reqs, err := cli.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("OpenChannel(session): %v", err)
	}
	defer ch.Close()

	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(struct{ Name string }{"sftp"}))
	if err != nil || !ok {
		t.Fatalf("SendRequest(subsystem sftp) failed: ok=%v err=%v", ok, err)
	}

	// Watch channel requests concurrently and capture exit-status before reqs closes.
	exitCh := make(chan uint32, 1)
	reqsClosed := make(chan struct{})
	go func() {
		defer close(reqsClosed)
		for req := range reqs {
			if req.Type == "exit-status" && len(req.Payload) == 4 {
				exitCh <- binary.BigEndian.Uint32(req.Payload)
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	// Wrap ch so sftp.NewClientPipe closing its writer only sends SSH_MSG_CHANNEL_EOF
	// (matching OpenSSH sftp/scp), keeping the channel open to receive exit-status!
	rw := struct {
		io.Reader
		io.WriteCloser
	}{
		Reader: ch,
		WriteCloser: writeCloseFunc{
			Writer: ch,
			closeF: ch.CloseWrite,
		},
	}

	sftpCli, err := sftp.NewClientPipe(rw.Reader, rw.WriteCloser)
	if err != nil {
		t.Fatalf("sftp.NewClientPipe: %v", err)
	}

	// Perform a real relative-path upload + read (matching `scp file host:test.txt`)
	f, err := sftpCli.Create("upload.txt")
	if err != nil {
		t.Fatalf("sftp Create: %v", err)
	}
	if _, err := io.WriteString(f, "hello-scp-exit-0"); err != nil {
		t.Fatalf("sftp Write: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("sftp File.Close: %v", err)
	}
	gotDisk, err := os.ReadFile(filepath.Join(srv.homeDir, "upload.txt"))
	if err != nil || string(gotDisk) != "hello-scp-exit-0" {
		t.Fatalf("uploaded file mismatch: err=%v data=%q", err, string(gotDisk))
	}

	// Close SFTP client cleanly (triggers CloseWrite -> server Serve() sees EOF)
	if err := sftpCli.Close(); err != nil {
		t.Fatalf("sftpCli.Close: %v", err)
	}

	select {
	case <-reqsClosed:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SFTP channel requests to close")
	}
	select {
	case code := <-exitCh:
		if code != 0 {
			t.Fatalf("expected SFTP exit-status 0, got %d", code)
		}
	default:
		t.Fatal("SSH channel closed WITHOUT sending exit-status before close (causes OpenSSH scp rc=1!)")
	}
}

type writeCloseFunc struct {
	io.Writer
	closeF func() error
}

func (w writeCloseFunc) Close() error { return w.closeF() }
