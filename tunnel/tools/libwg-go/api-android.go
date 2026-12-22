/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
import "C"

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"

	"github.com/amnezia-vpn/amneziawg-android/rotation"
)

type AndroidLogger struct {
	level C.int
	tag   *C.char
}

func cstring(s string) *C.char {
	b, err := unix.BytePtrFromString(s)
	if err != nil {
		b := [1]C.char{}
		return &b[0]
	}
	return (*C.char)(unsafe.Pointer(b))
}

func (l AndroidLogger) Printf(format string, args ...interface{}) {
	C.__android_log_write(l.level, l.tag, cstring(fmt.Sprintf(format, args...)))
}

// TunnelHandle owns the resources of one native tunnel.
type TunnelHandle struct {
	device  *device.Device
	uapi    net.Listener
	control *rotation.Control
}

func (h TunnelHandle) close() error {
	defer h.device.Close()
	var err error
	if h.uapi != nil {
		err = h.uapi.Close()
	}
	if h.control != nil {
		err = errors.Join(err, h.control.Stop())
	}
	return err
}

var tunnelHandles map[int32]TunnelHandle
var tunnelHandlesMutex sync.RWMutex
var nextTunnelHandle int64

func reserveTunnelHandle() int32 {
	tunnelHandlesMutex.Lock()
	defer tunnelHandlesMutex.Unlock()
	if nextTunnelHandle > math.MaxInt32 {
		return -1
	}
	id := int32(nextTunnelHandle)
	nextTunnelHandle++
	return id
}

func init() {
	tunnelHandles = make(map[int32]TunnelHandle)
	signals := make(chan os.Signal)
	signal.Notify(signals, unix.SIGUSR2)
	go func() {
		buf := make([]byte, os.Getpagesize())
		for {
			select {
			case <-signals:
				n := runtime.Stack(buf, true)
				if n == len(buf) {
					n--
				}
				buf[n] = 0
				C.__android_log_write(C.ANDROID_LOG_ERROR, cstring("AmneziaWG/Stacktrace"), (*C.char)(unsafe.Pointer(&buf[0])))
			}
		}
	}()
}

// awgTurnOn takes ownership of the detached TUN descriptor and publishes a
// handle only after startup succeeds.
//
//export awgTurnOn
func awgTurnOn(interfaceName string, tunFd int32, settings string, rotating bool) int32 {
	tag := cstring("AmneziaWG/" + interfaceName)
	logger := &device.Logger{
		Verbosef: AndroidLogger{level: C.ANDROID_LOG_DEBUG, tag: tag}.Printf,
		Errorf:   AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: tag}.Printf,
	}

	id := reserveTunnelHandle()
	if id < 0 {
		unix.Close(int(tunFd))
		logger.Errorf("Tunnel handle space exhausted")
		return -1
	}

	var identifier [2]byte
	if rotating {
		if _, err := io.ReadFull(rand.Reader, identifier[:]); err != nil {
			unix.Close(int(tunFd))
			logger.Errorf("Read rotation session identifier: %v", err)
			return -1
		}
	}

	// Pre-check nonblocking before transferring fd ownership; see docs/workarounds.md.
	if err := unix.SetNonblock(int(tunFd), true); err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("Set TUN nonblocking: %v", err)
		return -1
	}
	rawTUN, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		logger.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return -1
	}

	clock := rotation.SystemClock{}
	tunDevice, probeTUN := rotation.WrapTUN(rawTUN, rotating, binary.BigEndian.Uint16(identifier[:]), clock.Now)
	logger.Verbosef("Attaching to interface %v", name)
	dev := device.NewDevice(tunDevice, conn.NewStdNetBind(), logger)
	handle := TunnelHandle{device: dev}
	if probeTUN != nil {
		rotationTag := cstring("AmneziaWG/GoBackend")
		info := AndroidLogger{level: C.ANDROID_LOG_INFO, tag: rotationTag}
		warn := AndroidLogger{level: C.ANDROID_LOG_WARN, tag: rotationTag}
		handle.control = rotation.NewControl(clock, probeTUN.Probe, probeTUN.StopPump, func(key string, endpoint netip.AddrPort) error {
			return rotation.SetEndpoint(dev, key, endpoint.String())
		}, rotation.Log{
			Infof: func(format string, args ...any) { info.Printf("tunnel %d: %s", id, fmt.Sprintf(format, args...)) },
			Warnf: func(format string, args ...any) { warn.Printf("tunnel %d: %s", id, fmt.Sprintf(format, args...)) },
		})
	}
	published := false
	defer func() {
		if !published {
			if err := handle.close(); err != nil {
				logger.Errorf("Failed startup cleanup: %v", err)
			}
		}
	}()

	if err := dev.IpcSet(settings); err != nil {
		logger.Errorf("IpcSet: %v", err)
		return -1
	}
	dev.DisableSomeRoamingForBrokenMobileSemantics()

	uapiFile, err := ipc.UAPIOpen(name)
	if err != nil {
		logger.Errorf("UAPIOpen: %v", err)
	} else {
		uapi, err := ipc.UAPIListen(name, uapiFile)
		// FileListener duplicates the descriptor; UAPIListen never owns this file.
		if closeErr := uapiFile.Close(); closeErr != nil {
			logger.Errorf("Close UAPI file: %v", closeErr)
		}
		if err != nil {
			logger.Errorf("UAPIListen: %v", err)
		} else {
			handle.uapi = uapi
		}
	}

	if err := dev.Up(); err != nil {
		logger.Errorf("Unable to bring up device: %v", err)
		return -1
	}
	if handle.uapi != nil {
		go func(uapi net.Listener) {
			for {
				client, err := uapi.Accept()
				if err != nil {
					return
				}
				go dev.IpcHandle(client)
			}
		}(handle.uapi)
	}
	logger.Verbosef("Device started")

	tunnelHandlesMutex.Lock()
	tunnelHandles[id] = handle
	tunnelHandlesMutex.Unlock()
	published = true
	return id
}

// awgTurnOff removes the handle before closing resources so teardown does
// not block unrelated handles.
//
//export awgTurnOff
func awgTurnOff(tunnelHandle int32) {
	tunnelHandlesMutex.Lock()
	handle, ok := tunnelHandles[tunnelHandle]
	delete(tunnelHandles, tunnelHandle)
	tunnelHandlesMutex.Unlock()
	if !ok {
		return
	}
	if err := handle.close(); err != nil {
		AndroidLogger{level: C.ANDROID_LOG_WARN, tag: cstring("AmneziaWG/GoBackend")}.Printf("tunnel %d shutdown: %v", tunnelHandle, err)
	}
}

// awgStartRotation starts the handle's control. It reports -1 for a
// missing control, or -2 if the start was rejected.
//
//export awgStartRotation
func awgStartRotation(tunnelHandle int32, spec string) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	control := tunnelHandles[tunnelHandle].control
	if control == nil {
		return -1
	}
	if err := control.Start(spec); err != nil {
		if errors.Is(err, rotation.ErrControlNotLive) {
			return -1
		}
		AndroidLogger{level: C.ANDROID_LOG_WARN, tag: cstring("AmneziaWG/GoBackend")}.Printf("tunnel %d awgStartRotation: %v", tunnelHandle, err)
		return -2
	}
	return 0
}

// awgPollRotationRequests returns caller-owned ASCII, or nil without a
// live control.
//
//export awgPollRotationRequests
func awgPollRotationRequests(tunnelHandle int32) *C.char {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	control := tunnelHandles[tunnelHandle].control
	if control == nil {
		return nil
	}
	rows, live := control.Poll()
	if !live {
		return nil
	}
	return C.CString(rows)
}

// awgSubmitRotationResolution acknowledges a live token. It reports 1 for
// a stale token, -1 without a live control, or -2 for malformed input.
//
//export awgSubmitRotationResolution
func awgSubmitRotationResolution(tunnelHandle int32, publicKeyHex string, id int64, endpoints string) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	control := tunnelHandles[tunnelHandle].control
	if control == nil {
		return -1
	}
	accepted, err := control.Submit(publicKeyHex, id, endpoints)
	switch {
	case errors.Is(err, rotation.ErrControlNotLive):
		return -1
	case err != nil:
		AndroidLogger{level: C.ANDROID_LOG_WARN, tag: cstring("AmneziaWG/GoBackend")}.Printf("tunnel %d awgSubmitRotationResolution: %v", tunnelHandle, err)
		return -2
	case !accepted:
		return 1
	}
	return 0
}

// awgResetRotation resets live probes and invalidates outstanding requests.
//
//export awgResetRotation
func awgResetRotation(tunnelHandle int32) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	control := tunnelHandles[tunnelHandle].control
	if control == nil || !control.Reset() {
		return -1
	}
	return 0
}

//export awgGetSocketV4
func awgGetSocketV4(tunnelHandle int32) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd4()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export awgGetSocketV6
func awgGetSocketV6(tunnelHandle int32) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -1
	}
	fd, err := bind.PeekLookAtSocketFd6()
	if err != nil {
		return -1
	}
	return int32(fd)
}

//export awgGetConfig
func awgGetConfig(tunnelHandle int32) *C.char {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	settings, err := handle.device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export awgSetEndpoint
func awgSetEndpoint(tunnelHandle int32, publicKeyHex string, endpoint string) int32 {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -1
	}
	err := rotation.SetEndpoint(handle.device, publicKeyHex, endpoint)
	if err != nil {
		AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: cstring("AmneziaWG/GoBackend")}.Printf("awgSetEndpoint: %v", err)
		return -2
	}
	return 0
}

//export awgVersion
func awgVersion() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go/v3" {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

func main() {}
