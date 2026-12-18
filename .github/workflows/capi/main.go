package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"os"
	"sync"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/option"
)

var (
	mu       sync.Mutex
	instance *box.Box
	cancel   context.CancelFunc
)

//export StartSingBox
func StartSingBox(configPath *C.char) C.int {
	mu.Lock()
	defer mu.Unlock()

	if instance != nil {
		return 1 // 已在运行
	}

	path := C.GoString(configPath)
	data, err := os.ReadFile(path)
	if err != nil {
		return -1
	}

	var opts option.Options
	if err := json.Unmarshal(data, &opts); err != nil {
		return -2
	}

	ctx, c := context.WithCancel(context.Background())
	b, err := box.New(box.Options{
		Context: ctx,
		Options: opts,
	})
	if err != nil {
		c()
		return -3
	}

	if err := b.Start(); err != nil {
		c()
		return -4
	}

	instance = b
	cancel = c
	return 0
}

//export StopSingBox
func StopSingBox() {
	mu.Lock()
	defer mu.Unlock()

	if cancel != nil {
		cancel()
		cancel = nil
	}
	if instance != nil {
		_ = instance.Close()
		instance = nil
	}
}

func main() {}
