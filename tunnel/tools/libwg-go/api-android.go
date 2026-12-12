/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright © 2017-2022 Jason A. Donenfeld <Jason@zx2c4.com>. All Rights Reserved.
 */

package main

// #cgo LDFLAGS: -llog
// #include <android/log.h>
import "C"

import (
	"fmt"
	"math"
	"net"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"unsafe"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/ipc"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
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

type TunnelHandle struct {
	device    *device.Device
	uapi      net.Listener
	logger    *device.Logger
	activated bool
}

var tunnelHandles map[int32]TunnelHandle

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

//export awgTurnOn
func awgTurnOn(interfaceName string, tunFd int32, settings string) int32 {
	tag := cstring("AmneziaWG/" + interfaceName)
	logger := &device.Logger{
		Verbosef: AndroidLogger{level: C.ANDROID_LOG_DEBUG, tag: tag}.Printf,
		Errorf:   AndroidLogger{level: C.ANDROID_LOG_ERROR, tag: tag}.Printf,
	}

	tun, name, err := tun.CreateUnmonitoredTUNFromFD(int(tunFd))
	if err != nil {
		unix.Close(int(tunFd))
		logger.Errorf("CreateUnmonitoredTUNFromFD: %v", err)
		return -1
	}

	logger.Verbosef("Attaching to interface %v", name)
	device := device.NewDevice(tun, conn.NewStdNetBind(), logger)

	// Only interface settings are applied before Android protects the UDP sockets.
	// Peer settings are applied by awgActivate after protection succeeds.
	err = device.IpcSet(settings)
	if err != nil {
		logger.Errorf("IpcSet interface settings: %v", err)
		device.Close()
		return -1
	}
	device.DisableSomeRoamingForBrokenMobileSemantics()

	var uapi net.Listener
	uapiFile, err := ipc.UAPIOpen(name)
	if err != nil {
		logger.Errorf("UAPIOpen: %v", err)
	} else {
		uapi, err = ipc.UAPIListen(name, uapiFile)
		if err != nil {
			uapiFile.Close()
			logger.Errorf("UAPIListen: %v", err)
			uapi = nil
		}
	}

	// With no peers configured, Up opens the UDP sockets and starts the device
	// receive infrastructure without sending handshakes or keepalives.
	err = device.Up()
	if err != nil {
		logger.Errorf("Unable to bring up device: %v", err)
		if uapi != nil {
			uapi.Close()
		}
		device.Close()
		return -1
	}
	logger.Verbosef("Device sockets opened; waiting for Android UDP protection")

	var i int32
	for i = 0; i < math.MaxInt32; i++ {
		if _, exists := tunnelHandles[i]; !exists {
			break
		}
	}
	if i == math.MaxInt32 {
		logger.Errorf("Unable to find empty handle")
		if uapi != nil {
			uapi.Close()
		}
		device.Close()
		return -1
	}
	tunnelHandles[i] = TunnelHandle{device: device, uapi: uapi, logger: logger}
	return i
}

//export awgTurnOff
func awgTurnOff(tunnelHandle int32) {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return
	}
	delete(tunnelHandles, tunnelHandle)
	if handle.uapi != nil {
		handle.uapi.Close()
	}
	handle.device.Close()
}

//export awgActivate
func awgActivate(tunnelHandle int32, peerSettings string) int32 {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok || handle.activated {
		return -1
	}

	if strings.TrimSpace(peerSettings) != "" {
		if err := handle.device.IpcSet(peerSettings); err != nil {
			handle.logger.Errorf("Unable to apply peer settings after UDP protection: %v", err)
			return -1
		}
	}

	// Do not accept external UAPI changes until the initial peers are installed
	// after Android has protected every available UDP socket.
	handle.activated = true
	tunnelHandles[tunnelHandle] = handle
	if handle.uapi != nil {
		go func(listener net.Listener, dev *device.Device) {
			for {
				connection, err := listener.Accept()
				if err != nil {
					return
				}
				go dev.IpcHandle(connection)
			}
		}(handle.uapi, handle.device)
	}
	handle.logger.Verbosef("Peer configuration activated after UDP socket protection")
	return 0
}

//export awgGetSocketV4
func awgGetSocketV4(tunnelHandle int32) (fd int32) {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -2
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -2
	}
	// StdNetBind has no IPv4 socket when the platform reports EAFNOSUPPORT.
	// Its Peek method dereferences the absent socket, so recover that specific
	// startup-time absence instead of allowing a panic to cross the JNI boundary.
	defer func() {
		if recovered := recover(); recovered != nil {
			if strings.Contains(fmt.Sprint(recovered), "nil pointer dereference") {
				handle.logger.Verbosef("IPv4 UDP socket is unavailable: %v", recovered)
				fd = -1
				return
			}
			handle.logger.Errorf("Panic while inspecting IPv4 UDP socket: %v", recovered)
			fd = -2
		}
	}()
	socketFD, err := bind.PeekLookAtSocketFd4()
	if err != nil {
		handle.logger.Errorf("Unable to inspect IPv4 UDP socket: %v", err)
		return -2
	}
	return int32(socketFD)
}

//export awgGetSocketV6
func awgGetSocketV6(tunnelHandle int32) (fd int32) {
	handle, ok := tunnelHandles[tunnelHandle]
	if !ok {
		return -2
	}
	bind, _ := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if bind == nil {
		return -2
	}
	// See awgGetSocketV4: an unsupported address family has no UDP socket.
	defer func() {
		if recovered := recover(); recovered != nil {
			if strings.Contains(fmt.Sprint(recovered), "nil pointer dereference") {
				handle.logger.Verbosef("IPv6 UDP socket is unavailable: %v", recovered)
				fd = -1
				return
			}
			handle.logger.Errorf("Panic while inspecting IPv6 UDP socket: %v", recovered)
			fd = -2
		}
	}()
	socketFD, err := bind.PeekLookAtSocketFd6()
	if err != nil {
		handle.logger.Errorf("Unable to inspect IPv6 UDP socket: %v", err)
		return -2
	}
	return int32(socketFD)
}

//export awgGetConfig
func awgGetConfig(tunnelHandle int32) *C.char {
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
