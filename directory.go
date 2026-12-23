package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"marmot/internal/dht"
	"marmot/internal/mesh"
	"marmot/internal/wire"
)

type publicDirectory struct{ client *dht.Client }

func (d publicDirectory) Publish(ctx context.Context, signSeed wire.Key, salt []byte, seq uint64, value []byte) error {
	_, err := d.client.Publish(ctx, signSeed, salt, seq, value)
	return err
}

func (d publicDirectory) Lookup(ctx context.Context, signer wire.Key, salt []byte) ([]byte, error) {
	value, _, err := d.client.Lookup(ctx, signer, salt)
	return value, err
}

func directoryFor(st State) mesh.Directory {
	if st.NoDirectory {
		return nil
	}
	return publicDirectory{client: &dht.Client{}}
}

func directoryLine(s mesh.Status, now time.Time) string {
	switch {
	case !s.Directory:
		return "public directory: off"
	case s.Offered == 0:
		return "public directory: on, not published yet"
	}
	return "public directory: on, published " + now.Sub(time.Unix(s.Offered, 0)).Round(time.Second).String() + " ago"
}

func setDirectory(p paths, choice string) error {
	if choice != "on" && choice != "off" {
		return errors.New("usage: marmot directory on|off")
	}
	st, err := p.loadState()
	if err != nil {
		return err
	}
	st.NoDirectory = choice == "off"
	if err := p.saveState(st); err != nil {
		return err
	}
	fmt.Printf("public directory %s; restart marmot for this to take effect (sudo systemctl restart marmot)\n", choice)
	return nil
}
