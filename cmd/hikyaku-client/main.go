package main

import (
	"flag"
	"log"
	"net"
	"strconv"

	"github.com/SukkaW/hikyaku/client"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:1080", "SOCKS5 listen address")
	server := flag.String("server", "", "server address (host:port)")
	psk := flag.String("psk", "", "pre-shared key, any string")
	transport := flag.String("transport", "tcp", "carrier transport (tcp or quic)")
	carriers := flag.Int("carriers", 4, "maximum number of carriers")
	flag.Parse()

	if *server == "" {
		log.Fatal("-server is required")
	}
	if *psk == "" {
		log.Fatal("-psk is required")
	}
	if *carriers < 1 {
		log.Fatal("-carriers must be at least 1")
	}
	host, port, err := net.SplitHostPort(*server)
	if err != nil {
		log.Fatal("-server: ", err)
	}
	portNumber, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		log.Fatalf("-server: invalid port %q", port)
	}
	c, err := client.New(client.Config{
		Server:      host,
		Port:        uint16(portNumber),
		PSK:         *psk,
		Transport:   *transport,
		MaxCarriers: *carriers,
		Logf:        func(_ client.Level, format string, args ...any) { log.Printf(format, args...) },
	})
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("SOCKS5 listening on %s", ln.Addr())
	c.Warm()
	h := &inbound{client: c}
	log.Fatal(h.serve(ln))
}
