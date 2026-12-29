package web

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/bits"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Exercise only the public SVG API. Reconstruct and decode its output in Go,
// independently of the JS placement, interleaver and finite-field arithmetic.
func TestQRByteModeM(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node unavailable")
	}
	const script = `
const assert=require('node:assert/strict');
const {source,urls}=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
globalThis.document={createElementNS(ns,name){
  assert.equal(ns,'http://www.w3.org/2000/svg');
  return {name,attrs:{},children:[],append(...nodes){this.children.push(...nodes)},
    setAttribute(k,v){assert.ok(!/^on|^style$|href/i.test(k));this.attrs[k]=String(v)}};
}};
require('node:vm').runInThisContext(source);
for(const url of [null,{},'', 'http://a.test/', 'javascript:alert(1)', '//a.test/',
 'https://a.test/?ticket=123','https://a.test/#ticket=123','https://a.test/?','https://a.test/#',
 'https://a.test', 'https://a.test:443/', 'https://a.test:8443/', 'https://127.1/', 'https://999.999.0.1/',
 'https://a.test/?token=123','https://a.test/#invite=123','https://a.test/?code=123',
 'https://a.test/invite','https://a.test/../','https://a.test//','https://u:p@a.test/',
 'https://admin@a.test/','https://@a.test/','https://a.test\\evil/', 'https://a.test/%2f',
 'https://a..test/','https://-a.test/','https://a.test/\n',' https://a.test/',
 'https://'+'x'.repeat(64)+'.test/', 'https://'+('x'.repeat(63)+'.').repeat(3)+'y'.repeat(62)+'/']) {
  assert.equal(LinkPortQR.valid(url),false,String(url));
  assert.throws(()=>LinkPortQR.svg(url));
}
const result=urls.map(url=>{
  assert.equal(LinkPortQR.valid(url),true,url);
  const svg=LinkPortQR.svg(url);
  assert.equal(svg.name,'svg');
  assert.deepEqual(svg.children.map(e=>e.name),['rect','path']);
  const [rect,path]=svg.children;
  const side=Number(rect.attrs.width);
  assert.equal(rect.attrs.height,String(side));
  assert.equal(svg.attrs.viewBox,'0 0 '+side+' '+side);
  assert.equal(rect.attrs.fill,'#fff');assert.equal(path.attrs.fill,'#000');
  return {side,path:path.attrs.d};
});
process.stdout.write(JSON.stringify(result));`
	// Byte capacities and block grouping from the M tables. Include each
	// version's upper and lower boundaries within the service URL domain limit.
	capacities := []int{14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287}
	urls := []string{"https://a/", "https://a.co/", "https://lp-alice-reports.example.test/"}
	for _, limit := range capacities {
		for _, length := range []int{limit, limit + 1} {
			if length > 262 {
				continue
			}
			urls = append(urls, qrURL(length))
		}
	}
	urls = append(urls, qrURL(262))
	in, err := json.Marshal(map[string]any{"source": string(renderTemplateAsset("ui/qr.js")), "urls": urls})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), node, "-e", script)
	cmd.Stdin = bytes.NewReader(in)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("QR Node runner: %v %s", err, out)
	}
	var images []struct {
		Side int
		Path string
	}
	if err := json.Unmarshal(out, &images); err != nil || len(images) != len(urls) {
		t.Fatalf("QR output: %v", err)
	}
	for i, image := range images {
		url := urls[i]
		version := 1
		for len(url) > capacities[version-1] {
			version++
		}
		t.Run(fmt.Sprintf("v%d-%dbytes", version, len(url)), func(t *testing.T) {
			if image.Side != 17+4*version+8 {
				t.Fatalf("incorrect size %d", image.Side)
			}
			matrix := readQRPath(t, image.Side, image.Path)
			stream := qrReadModules(t, matrix, version)
			payload := qrCheckBlocks(t, stream, version)
			// Byte mode, big-endian byte count, exact bytes, four terminator
			// bits and alternating pad bytes. Check all bits, not just a prefix.
			width := 8
			if version >= 10 {
				width = 16
			}
			bit := 0
			read := func(n int) int {
				v := 0
				for range n {
					v = v*2 + int(payload[bit/8]>>(7-bit%8)&1)
					bit++
				}
				return v
			}
			if read(4) != 4 || read(width) != len(url) {
				t.Fatal("invalid mode or byte count")
			}
			for i := range len(url) {
				if byte(read(8)) != url[i] {
					t.Fatalf("payload differs at %d", i)
				}
			}
			if read(4) != 0 {
				t.Fatal("missing terminator")
			}
			for i := 0; bit < len(payload)*8; i++ {
				if read(8) != []int{0xec, 0x11}[i%2] {
					t.Fatal("incorrect padding")
				}
			}
		})
	}
}

func qrURL(length int) string {
	remaining := length - len("https:///")
	var labels []string
	for len(labels) == 0 || remaining > 63 {
		count := min(63, remaining-3)
		labels = append(labels, strings.Repeat("a", count))
		remaining -= count + 1
	}
	labels = append(labels, strings.Repeat("z", remaining))
	return "https://" + strings.Join(labels, ".") + "/"
}

func readQRPath(t *testing.T, side int, path string) [][]int {
	t.Helper()
	n := side - 8
	matrix := make([][]int, n)
	for y := range matrix {
		matrix[y] = make([]int, n)
	}
	re := regexp.MustCompile(`M(\d+) (\d+)h(\d+)v1h-(\d+)z`)
	parsed := 0
	for _, run := range re.FindAllStringSubmatch(path, -1) {
		parsed += len(run[0])
		x, _ := strconv.Atoi(run[1])
		y, _ := strconv.Atoi(run[2])
		width, _ := strconv.Atoi(run[3])
		if x < 4 || y < 4 || x+width > side-4 || y >= side-4 || width < 1 || run[3] != run[4] {
			t.Fatal("invalid path or quiet zone")
		}
		for i := range width {
			matrix[y-4][x+i-4] = 1
		}
	}
	if parsed != len(path) {
		t.Fatal("unexpected SVG path command")
	}
	return matrix
}

func qrReadModules(t *testing.T, g [][]int, version int) []byte {
	t.Helper()
	n := len(g)
	reserved := make([][]bool, n)
	for y := range reserved {
		reserved[y] = make([]bool, n)
	}
	get := func(x, y int) int { reserved[y][x] = true; return g[y][x] }
	check := func(x, y int, black bool) {
		if (get(x, y) == 1) != black {
			t.Fatalf("function module (%d,%d) incorrect", x, y)
		}
	}
	for _, corner := range [][2]int{{0, 0}, {n - 7, 0}, {0, n - 7}} {
		for j := -1; j <= 7; j++ {
			for i := -1; i <= 7; i++ {
				x, y := corner[0]+i, corner[1]+j
				if x >= 0 && y >= 0 && x < n && y < n {
					border := min(i, j, 6-i, 6-j)
					check(x, y, border == 0 || border >= 2)
				}
			}
		}
	}
	for i := 8; i < n-8; i++ {
		check(i, 6, i%2 == 0)
		check(6, i, i%2 == 0)
	}
	if version >= 2 {
		centers := []int{6, n - 7}
		if version >= 7 {
			centers = []int{6, (n - 1) / 2, n - 7}
		}
		for _, cy := range centers {
			for _, cx := range centers {
				if (cx == 6 && cy != (n-1)/2) || (cy == 6 && cx == n-7) {
					continue
				}
				for y := -2; y <= 2; y++ {
					for x := -2; x <= 2; x++ {
						check(cx+x, cy+y, x*x+y*y == 0 || x*x+y*y >= 4)
					}
				}
			}
		}
	}
	check(8, n-8, true)
	// Read each format copy MSB first. M uses 00 plus the mask number.
	f1, f2 := 0, 0
	for i := 0; i < 9; i++ {
		if i != 6 {
			f1 = f1*2 + get(i, 8)
		}
	}
	for i := 7; i >= 0; i-- {
		if i != 6 {
			f1 = f1*2 + get(8, i)
		}
	}
	for i := n - 1; i >= n-7; i-- {
		f2 = f2*2 + get(8, i)
	}
	for i := n - 8; i < n; i++ {
		f2 = f2*2 + get(i, 8)
	}
	format := f1 ^ 0x5412
	mask := format >> 10
	if f1 != f2 || mask > 7 || qrRemainder(format, 0x537) != 0 {
		t.Fatalf("bad format M: %#x %#x", f1, f2)
	}
	if version >= 7 {
		v1, v2 := 0, 0
		for i := 17; i >= 0; i-- {
			x, y := n-11+i%3, i/3
			v1 = v1*2 + get(x, y)
			v2 = v2*2 + get(y, x)
		}
		if v1 != v2 || v1>>12 != version || qrRemainder(v1, 0x1f25) != 0 {
			t.Fatal("incorrect BCH version information")
		}
	}
	var stream []byte
	index := 0
	for stripe := 0; stripe < n/2; stripe++ {
		col := n - 1 - 2*stripe
		if col <= 6 {
			col--
		}
		for row := range n {
			y := row
			if stripe%2 == 0 {
				y = n - 1 - row
			}
			for x := col; x >= col-1; x-- {
				if reserved[y][x] {
					continue
				}
				m := []int{(x + y) & 1, y & 1, x % 3, (x + y) % 3, (y/2 + x/3) & 1, x * y % 6, ((x*y)&1 + x*y%3) % 2, ((x+y)&1 + x*y%3) % 2}
				value := g[y][x]
				if m[mask] == 0 {
					value ^= 1
				}
				if index%8 == 0 {
					stream = append(stream, 0)
				}
				stream[index/8] |= byte(value << (7 - index%8))
				index++
			}
		}
	}
	if version >= 2 && version <= 6 {
		if index%8 != 7 || stream[len(stream)-1] != 0 {
			t.Fatal("bad remainder modules")
		}
		stream = stream[:len(stream)-1]
	} else if index%8 != 0 {
		t.Fatal("unexpected remainder modules")
	}
	return stream
}

func qrRemainder(v, poly int) int {
	for bits.Len(uint(v)) >= bits.Len(uint(poly)) {
		v ^= poly << (bits.Len(uint(v)) - bits.Len(uint(poly)))
	}
	return v
}

func qrCheckBlocks(t *testing.T, stream []byte, version int) []byte {
	t.Helper()
	// Independent grouping table: number of short blocks, payload bytes per
	// short block, number of long blocks, parity bytes per block.
	groups := [][4]int{{1, 16, 0, 10}, {1, 28, 0, 16}, {1, 44, 0, 26}, {2, 32, 0, 18}, {2, 43, 0, 24}, {4, 27, 0, 16},
		{4, 31, 0, 18}, {2, 38, 2, 22}, {3, 36, 2, 22}, {4, 43, 1, 26}, {1, 50, 4, 30}, {6, 36, 2, 22}}
	layout := groups[version-1]
	short, size, long, ecc := layout[0], layout[1], layout[2], layout[3]
	if len(stream) != (short+long)*(size+ecc)+long {
		t.Fatalf("codeword count %d", len(stream))
	}
	blocks := make([][]byte, short+long)
	pos := 0
	for col := 0; col <= size+ecc; col++ {
		for b := range blocks {
			if col == size && b < short {
				continue
			}
			blocks[b] = append(blocks[b], stream[pos])
			pos++
		}
	}
	// Logarithm tables for evaluation of every received polynomial at each
	// generator root. A zero syndrome is required for every block and root.
	var exp [255]int
	var log [256]int
	v := 1
	for k := range exp {
		exp[k], log[v] = v, k
		v <<= 1
		if v >= 256 {
			v ^= 0x11d
		}
	}
	var data []byte
	for i, block := range blocks {
		for root := range ecc {
			syndrome := 0
			for _, c := range block {
				if syndrome != 0 {
					syndrome = exp[(log[syndrome]+root)%255]
				}
				syndrome ^= int(c)
			}
			if syndrome != 0 {
				t.Fatalf("block %d root %d syndrome %d", i, root, syndrome)
			}
		}
		data = append(data, block[:len(block)-ecc]...)
	}
	return data
}
