package client

import (
	"encoding/json"
	"github.com/iqhive/netsplain/pkg/common"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func TestQUICCongestionInBuiltExecutable(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "main.go")
	bin := filepath.Join(dir, "probe")
	code := `package main
import("encoding/json";"os";"runtime/debug";_ "github.com/quic-go/quic-go";_ "github.com/qoke/mp-quic-go";"github.com/iqhive/netsplain/pkg/common")
func main(){bi,ok:=debug.ReadBuildInfo();if !ok{panic("no build info")};ver:="";for _,d:=range bi.Deps{if d.Path==common.QUICGoModule{ver=d.Version;if d.Replace!=nil{ver=d.Replace.Version}}};if ver==""{panic("no quic-go version")};cc:=common.QUICCongestion(common.QUICGoModule,common.CCSideClient);if cc.Detail!="quic-go "+ver{panic("wrong version detail")};mp:=common.QUICCongestion(common.MPQUICGoModule,common.CCSideClient);if mp.Algorithm!="newreno"||mp.Source!=common.CCSourceLibrary||mp.Detail==""{panic("MP-QUIC linked metadata")};json.NewEncoder(os.Stdout).Encode(cc)}
`
	if e := os.WriteFile(src, []byte(code), 0600); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "build", "-p", "1", "-o", bin, src)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("build: %v: %s", e, out)
	}
	out, e := exec.Command(bin).CombinedOutput()
	if e != nil {
		t.Fatalf("probe: %v: %s", e, out)
	}
	var cc common.CongestionControl
	if e = json.Unmarshal(out, &cc); e != nil {
		t.Fatal(e)
	}
	if cc.Algorithm != "newreno" || cc.Source != common.CCSourceLibrary || cc.Side != common.CCSideClient {
		t.Fatalf("linked executable: %+v", cc)
	}
}
