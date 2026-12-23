package main

import (
	"bufio"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The test binary runs itself as feniced.
func TestMain(m *testing.M) {
	if os.Getenv("FENICED_TEST_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

func feniced(args ...string) *exec.Cmd {
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), "FENICED_TEST_MAIN=1")
	return cmd
}

// The worker serves on the two sockets that its parent bound and passed on.
func TestDNSWorkerServesOnTheSocketsItIsGiven(t *testing.T) {
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	udpFile, err := udp.File()
	if err != nil {
		t.Fatal(err)
	}
	tcpFile, err := tcp.File()
	if err != nil {
		t.Fatal(err)
	}
	cmd := feniced("dns-worker", "-vm", "3", "-upstream", "127.0.0.1:1")
	cmd.ExtraFiles = []*os.File{udpFile, tcpFile}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	// Only the worker holds the sockets now.
	for _, c := range []interface{ Close() error }{udp, tcp, udpFile, tcpFile} {
		_ = c.Close()
	}

	conn, err := net.Dial("udp4", udp.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	query := dnsmessage.Message{Questions: []dnsmessage.Question{{
		Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeAAAA, Class: dnsmessage.ClassINET,
	}}}
	raw, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 512)); err != nil {
		t.Fatalf("no reply over UDP: %v", err)
	}
	c, err := net.Dial("tcp4", tcp.Addr().String())
	if err != nil {
		t.Fatalf("TCP: %v", err)
	}
	_ = c.Close()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil || !strings.Contains(line, `"vm":3,"kind":"dns","name":"example.com.","type":"AAAA","verdict":"nodata"`) {
		t.Errorf("log line %q, %v", line, err)
	}

	// feniced reads the log. DNS goes on when it is gone.
	_ = stdout.Close()
	for i := range 5 {
		if _, err := conn.Write(raw); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Read(make([]byte, 512)); err != nil {
			t.Fatalf("query %d after the log reader is gone: %v", i, err)
		}
		time.Sleep(20 * time.Millisecond) // let the worker write its log line
	}
}

func TestDNSWorkerRefusesBadArguments(t *testing.T) {
	for _, args := range [][]string{
		{"-vm", "3"},
		{"-vm", "0", "-upstream", "1.1.1.1:53"},
		{"-vm", "3", "-upstream", "[2606:4700::1111]:53"},
	} {
		out, err := feniced(append([]string{"dns-worker"}, args...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "need -vm ID and -upstream") {
			t.Errorf("%q: %v, %s", args, err, out)
		}
	}
}
