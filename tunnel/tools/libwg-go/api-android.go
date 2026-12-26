/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
// #include <jni.h>
// void protectVpnSockets(JNIEnv *env, jobject service, jmethodID method, jint v4, jint v6);
import "C"

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"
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

var tunnelHandles map[int32]TunnelHandle
var closingHandles = make(map[int32]chan struct{})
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
	bind := &protectableBind{
		Bind:  conn.NewStdNetBind(),
		warnf: AndroidLogger{level: C.ANDROID_LOG_WARN, tag: cstring("AmneziaWG/GoBackend")}.Printf,
	}
	dev := device.NewDevice(tunDevice, bind, logger)
	handle := TunnelHandle{device: dev, bind: bind, workers: new(sync.WaitGroup)}
	if probeTUN != nil {
		info := AndroidLogger{level: C.ANDROID_LOG_INFO, tag: tag}
		warn := AndroidLogger{level: C.ANDROID_LOG_WARN, tag: tag}
		handle.control = rotation.NewControl(clock, probeTUN.Probe, probeTUN.StopPump, func(key string, endpoint netip.AddrPort) error {
			return rotation.SetEndpoint(dev, key, endpoint.String())
		}, func(key string) (time.Time, error) {
			return rotation.LastHandshake(dev, key)
		}, rotation.Log{
			Infof: info.Printf,
			Warnf: warn.Printf,
		})
	}
	published := false
	defer func() {
		if !published {
			reportTunnelClose(id, handle.close())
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
			handle.uapi = &uapiServer{Listener: uapi}
		}
	}

	if err := handle.startDevice(dev.IpcHandle, dev.Up); err != nil {
		logger.Errorf("Unable to bring up device: %v", err)
		return -1
	}
	logger.Verbosef("Device started")

	tunnelHandlesMutex.Lock()
	tunnelHandles[id] = handle
	handle.watchDeviceClose(func() bool {
		_, _, ok := detachTunnelHandle(id)
		return ok
	}, func(err error) { finishTunnelClose(id, err) })
	tunnelHandlesMutex.Unlock()
	published = true
	return id
}

func detachTunnelHandle(id int32) (TunnelHandle, <-chan struct{}, bool) {
	tunnelHandlesMutex.Lock()
	defer tunnelHandlesMutex.Unlock()
	handle, ok := tunnelHandles[id]
	if ok {
		delete(tunnelHandles, id)
		closingHandles[id] = make(chan struct{})
	}
	return handle, closingHandles[id], ok
}

func finishTunnelClose(id int32, err error) {
	reportTunnelClose(id, err)
	tunnelHandlesMutex.Lock()
	defer tunnelHandlesMutex.Unlock()
	close(closingHandles[id])
	delete(closingHandles, id)
}

func reportTunnelClose(id int32, err error) {
	if err != nil {
		AndroidLogger{level: C.ANDROID_LOG_WARN, tag: cstring("AmneziaWG/GoBackend")}.Printf("tunnel %d shutdown: %v", id, err)
	}
}

// awgTurnOff removes the handle before closing resources so teardown does
// not block unrelated handles.
//
//export awgTurnOff
func awgTurnOff(tunnelHandle int32) {
	handle, closed, ownsClose := detachTunnelHandle(tunnelHandle)
	if ownsClose {
		finishTunnelClose(tunnelHandle, handle.close())
	} else if closed != nil {
		// A self-close may have detached the handle but still be joining its workers.
		reportTunnelClose(tunnelHandle, waitTeardown(closed))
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

// awgPollRotationRequests returns caller-owned ASCII. An ordinary live
// device returns an empty string; a retired handle returns nil.
//
//export awgPollRotationRequests
func awgPollRotationRequests(tunnelHandle int32) *C.char {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	if handle.control == nil {
		return C.CString("")
	}
	rows, live := handle.control.Poll()
	if !live {
		return nil
	}
	return C.CString(rows)
}

// awgGetRotationStatus returns caller-owned ASCII candidate status rows (see
// rotation.Control.Status). An ordinary live device returns an empty string;
// a retired handle or a stopped control returns nil.
//
//export awgGetRotationStatus
func awgGetRotationStatus(tunnelHandle int32) *C.char {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return nil
	}
	if handle.control == nil {
		return C.CString("")
	}
	rows, live := handle.control.Status()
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
// A handle without live rotation ignores it.
//
//export awgResetRotation
func awgResetRotation(tunnelHandle int32) {
	tunnelHandlesMutex.RLock()
	defer tunnelHandlesMutex.RUnlock()
	if control := tunnelHandles[tunnelHandle].control; control != nil {
		control.Reset()
	}
}

// awgProtectSockets keeps the bind open across the synchronous Java callback.
//
//export awgProtectSockets
func awgProtectSockets(tunnelHandle int32, env *C.JNIEnv, service C.jobject, method C.jmethodID) {
	tunnelHandlesMutex.RLock()
	handle, ok := tunnelHandles[tunnelHandle]
	tunnelHandlesMutex.RUnlock()
	// The environment and local reference are valid only on the calling JNI thread.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if ok {
		handle.bind.withSocketFDs(func(v4, v6 int) {
			C.protectVpnSockets(env, service, method, C.jint(v4), C.jint(v6))
		})
	} else {
		C.protectVpnSockets(env, service, method, -1, -1)
	}
}

//export awgGetConfig
func awgGetConfig(tunnelHandle int32) *C.char {
	// A stuck IpcGet must not hold the table lock that awgTurnOff needs.
	tunnelHandlesMutex.RLock()
	handle, ok := tunnelHandles[tunnelHandle]
	tunnelHandlesMutex.RUnlock()
	if !ok {
		return nil
	}
	settings, ok := handle.config()
	if !ok {
		return nil
	}
	return C.CString(settings)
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
