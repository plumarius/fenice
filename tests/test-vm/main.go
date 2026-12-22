// Command test-vm boots a host disk image in the Proxmox test VM and waits
// for the health line on its serial console. It runs on the Mac, and only
// the owner of a test VM can run it: make check and CI never do.
//
// Usage: go run ./tests/test-vm IMG LOG
//
//	IMG  the host disk image (bin/fenice-BOARD.img), the same file that
//	     make test boots in QEMU
//	LOG  where the serial console is written. It holds the VM's address,
//	     router and DNS server, so it stays on the Mac.
//
// It reads the Site config, ~/.config/fenice/site.toml; docs/site.example.toml
// lists the keys. It talks to Proxmox only through its API, with a token
// that may change this one VM, create disks, and upload files to one
// storage (docs/research/proxmox-test-vm.md):
//
//  1. stop the VM if it runs
//  2. upload IMG to the upload storage
//  3. import the upload as the VM's disk scsi0, and delete the old disk
//  4. start the VM with its CPU frozen (the freeze option)
//  5. connect to its serial console, then let the CPU run, so no line is lost
//  6. wait for "fenice: HEALTHY" or "fenice: FAILED"
//  7. stop the VM
//
// test-vm never makes a boot entry. The firmware boots
// EFI/BOOT/BOOTX64.EFI through the entry it makes itself, and it gives that
// entry no load options (decision 24).
//
// A Ctrl-C leaves the VM running; the next run stops it in step 1.
//
// Exit status: 0 on HEALTHY, 1 on FAILED, timeout or an error, 2 on bad input.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The name of the upload in the upload storage. Proxmox only imports files
// with a disk image extension; each run overwrites the last upload.
const upload = "fenice-test-vm.raw"

// How long the VM may take to print the health line, and how long one API
// call or Proxmox task may take, the upload included.
const (
	bootTimeout = 2 * time.Minute
	apiTimeout  = 2 * time.Minute
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: test-vm IMG LOG")
		os.Exit(2)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		fail(2, err)
	}
	site, err := readSite(filepath.Join(home, ".config/fenice/site.toml"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "test-vm:", err)
		fmt.Fprintln(os.Stderr, "This test needs a Proxmox test VM. docs/site.example.toml lists the keys.")
		os.Exit(2)
	}
	pass, err := exec.Command("pass", "show", site["proxmox_token_pass"]).Output()
	if err != nil {
		fail(2, fmt.Errorf("pass show %s: %w", site["proxmox_token_pass"], err))
	}
	token, _, _ := strings.Cut(string(pass), "\n")
	px := &proxmox{
		api:  strings.TrimSuffix(site["proxmox_url"], "/") + "/api2/json",
		auth: "PVEAPIToken=" + token,
		vm:   "/nodes/" + site["proxmox_node"] + "/qemu/" + site["test_vm_id"],
		http: &http.Client{
			Transport: &http.Transport{TLSClientConfig: pinned(site["proxmox_fingerprint"])},
			Timeout:   apiTimeout,
		},
		node: "/nodes/" + site["proxmox_node"],
	}
	healthy, err := run(px, site, os.Args[1], os.Args[2])
	if err != nil {
		fail(1, err)
	}
	if !healthy {
		os.Exit(1)
	}
}

func fail(code int, err error) {
	fmt.Fprintln(os.Stderr, "test-vm:", err)
	os.Exit(code)
}

// The keys of the Site config that this test reads.
var siteKeys = []string{
	"proxmox_url", "proxmox_fingerprint", "proxmox_node", "proxmox_token_pass",
	"test_vm_id", "test_vm_disk_storage", "test_vm_upload_storage",
}

// readSite reads the flat key = "value" lines of the Site config. Lines
// that start with # are comments. Keys other tools use are left alone.
func readSite(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	site := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		v = strings.TrimSpace(v)
		if !ok || len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return nil, fmt.Errorf("%s:%d: want key = \"value\"", path, i+1)
		}
		site[strings.TrimSpace(k)] = v[1 : len(v)-1]
	}
	for _, k := range siteKeys {
		if site[k] == "" {
			return nil, fmt.Errorf("%s: no %s", path, k)
		}
	}
	return site, nil
}

// pinned accepts only the server certificate whose SHA-256 fingerprint is
// fp, written as Proxmox shows it (pvenode cert info): hex pairs with
// colons. Proxmox signs its certificate with its own CA, so the system's
// CAs do not know it. As decision 19 says, the pin is checked in
// VerifyConnection, which also runs on a resumed session.
func pinned(fp string) *tls.Config {
	want := strings.ToLower(strings.ReplaceAll(fp, ":", ""))
	return &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // replaced by the pin check in VerifyConnection below
		VerifyConnection: func(cs tls.ConnectionState) error {
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if hex.EncodeToString(sum[:]) != want {
				return errors.New("the Proxmox certificate does not match proxmox_fingerprint")
			}
			return nil
		},
	}
}

func run(px *proxmox, site map[string]string, img, logPath string) (bool, error) {
	status, err := px.get(px.vm + "/status/current")
	if err != nil {
		return false, err
	}
	if status["status"] == "running" {
		fmt.Println("stopping the test VM")
		if err := px.task(px.vm+"/status/stop", nil); err != nil {
			return false, err
		}
	}

	fmt.Println("uploading", img)
	if err := px.upload(site["test_vm_upload_storage"], img); err != nil {
		return false, err
	}
	err = px.task(px.vm+"/config", url.Values{
		"scsi0":  {site["test_vm_disk_storage"] + ":0,import-from=" + site["test_vm_upload_storage"] + ":import/" + upload},
		"freeze": {"1"},
	})
	if err != nil {
		return false, err
	}
	// The old disk is now an unused disk of the VM: delete it.
	config, err := px.get(px.vm + "/config")
	if err != nil {
		return false, err
	}
	var unused []string
	for k := range config {
		if strings.HasPrefix(k, "unused") {
			unused = append(unused, k)
		}
	}
	if len(unused) > 0 {
		if err := px.task(px.vm+"/config", url.Values{"delete": {strings.Join(unused, ",")}}); err != nil {
			return false, err
		}
	}

	fmt.Println("starting the test VM")
	if err := px.task(px.vm+"/status/start", nil); err != nil {
		return false, err
	}
	defer func() {
		if err := px.task(px.vm+"/status/stop", nil); err != nil {
			fmt.Fprintln(os.Stderr, "test-vm: stopping the VM:", err)
		}
	}()
	log, err := os.Create(logPath)
	if err != nil {
		return false, err
	}
	defer func() { _ = log.Close() }() // each Write went to the file already
	return px.watchConsole(log)
}

// watchConsole connects to the VM's first serial port, lets its CPU run,
// and copies the console to log until a line has "fenice: HEALTHY" or
// "fenice: FAILED". It prints that line.
func (px *proxmox) watchConsole(log io.Writer) (bool, error) {
	term, err := px.post(px.vm+"/termproxy", url.Values{"serial": {"serial0"}})
	if err != nil {
		return false, err
	}
	var t struct{ Port, Ticket, User string }
	if err := json.Unmarshal(term, &t); err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), bootTimeout)
	defer cancel()
	q := url.Values{"port": {t.Port}, "vncticket": {t.Ticket}}
	req, err := http.NewRequestWithContext(ctx, "GET", px.api+px.vm+"/vncwebsocket?"+q.Encode(), nil)
	if err != nil {
		return false, err
	}
	key := make([]byte, 16)
	rand.Read(key)
	req.Header.Set("Authorization", px.auth)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
	req.Header.Set("Sec-WebSocket-Protocol", "binary")
	// Without the client's Timeout: it wraps the body in a reader that
	// cannot write. ctx limits this request instead.
	resp, err := (&http.Client{Transport: px.http.Transport}).Do(req)
	if err != nil {
		return false, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close() // only read
		return false, fmt.Errorf("console: %s", resp.Status)
	}
	ws := resp.Body.(io.ReadWriteCloser) // net/http gives this on a 101 answer
	defer func() { _ = ws.Close() }()
	// After a 101 answer the request's context no longer closes the
	// connection, so a silent VM would block the reads forever.
	defer context.AfterFunc(ctx, func() { _ = ws.Close() })()

	// The console's first message is the login, "user:ticket\n"; it
	// answers "OK".
	var mask [4]byte
	rand.Read(mask[:])
	if err := writeFrame(ws, []byte(t.User+":"+t.Ticket+"\n"), mask); err != nil {
		return false, err
	}
	r := bufio.NewReader(ws)
	if ok, err := consoleData(r); err != nil || string(ok) != "OK" {
		return false, fmt.Errorf("console login: %q %v", ok, err)
	}
	if err := px.task(px.vm+"/status/resume", nil); err != nil {
		return false, err
	}

	var line []byte
	for {
		p, err := consoleData(r)
		if err != nil {
			if ctx.Err() != nil {
				return false, fmt.Errorf("no health line after %v", bootTimeout)
			}
			return false, fmt.Errorf("console: %w", err)
		}
		if _, err := log.Write(p); err != nil {
			return false, err
		}
		line = append(line, p...)
		for {
			i := bytes.IndexByte(line, '\n')
			if i < 0 {
				break
			}
			s := strings.TrimRight(string(line[:i]), "\r")
			line = line[i+1:]
			switch {
			case strings.Contains(s, "fenice: HEALTHY"):
				fmt.Println(s)
				return true, nil
			case strings.Contains(s, "fenice: FAILED"):
				fmt.Println(s)
				return false, nil
			}
		}
	}
}

// consoleData reads frames until one carries data, and fails on a close.
func consoleData(r *bufio.Reader) ([]byte, error) {
	for {
		op, p, err := readFrame(r)
		switch {
		case err != nil:
			return nil, err
		case op == opClose:
			return nil, errors.New("the console closed")
		case op == opText || op == opBinary || op == 0:
			return p, nil
		}
	}
}

// proxmox is the Proxmox VE API with one token.
type proxmox struct {
	api, auth string
	node, vm  string
	http      *http.Client
}

func (px *proxmox) do(method, path, contentType string, body io.Reader) (json.RawMessage, error) {
	req, err := http.NewRequest(method, px.api+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", px.auth)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := px.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }() // only read
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	// Proxmox puts the reason into the status line, and the details of a
	// bad parameter into "errors".
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: %s %s", method, path, resp.Status, bytes.TrimSpace(b))
	}
	var r struct{ Data json.RawMessage }
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, path, err)
	}
	return r.Data, nil
}

func (px *proxmox) post(path string, form url.Values) (json.RawMessage, error) {
	return px.do("POST", path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
}

func (px *proxmox) get(path string) (map[string]any, error) {
	data, err := px.do("GET", path, "", nil)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(data, &m)
}

// task makes a call that starts a Proxmox task, and waits for the task to
// end with "OK".
func (px *proxmox) task(path string, form url.Values) error {
	data, err := px.post(path, form)
	if err != nil {
		return err
	}
	return px.wait(data)
}

func (px *proxmox) wait(data json.RawMessage) error {
	var upid string
	if err := json.Unmarshal(data, &upid); err != nil {
		return fmt.Errorf("want a task id, got %s", data)
	}
	for start := time.Now(); time.Since(start) < apiTimeout; time.Sleep(time.Second) {
		s, err := px.get(px.node + "/tasks/" + url.PathEscape(upid) + "/status")
		if err != nil {
			return err
		}
		if s["status"] == "stopped" {
			if s["exitstatus"] != "OK" {
				return fmt.Errorf("task %s: %v", upid, s["exitstatus"])
			}
			return nil
		}
	}
	return fmt.Errorf("task %s: still running after %v", upid, apiTimeout)
}

// upload sends the file img to the storage as the import file named by
// upload.
func (px *proxmox) upload(storage, img string) error {
	f, err := os.Open(img)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // only read
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if err := mw.WriteField("content", "import"); err != nil {
		return err
	}
	part, err := mw.CreateFormFile("filename", upload)
	if err != nil {
		return err
	}
	if _, err := io.Copy(part, f); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	data, err := px.do("POST", px.node+"/storage/"+storage+"/upload", mw.FormDataContentType(), &body)
	if err != nil {
		return err
	}
	return px.wait(data)
}
