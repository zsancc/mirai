//go:build !linux

package main

import "os"

type tunFDReceiver struct{}

func startTunFDReceiver(_ string) (*tunFDReceiver, error) {
	return &tunFDReceiver{}, nil
}

func (r *tunFDReceiver) takePendingFile() *os.File {
	return nil
}

func (r *tunFDReceiver) Close() {}
