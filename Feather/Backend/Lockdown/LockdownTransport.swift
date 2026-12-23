//
//  LockdownTransport.swift
//  Feather
//
//  Reaches this device's own lockdownd without a loopback VPN.
//  Technique from ldprobe by zhosix: https://github.com/zhosix/ldprobe
//

import Darwin
import Foundation
import IDeviceSwift

/// The app sandbox blocks direct IPv4 connections to the local lockdownd port, and lockdownd on
/// iOS 26.4+ rejects loopback peers. An IPv4-mapped IPv6 socket bound to lo0 avoids the first, and
/// using a real interface address avoids the second. This needs Wi-Fi or Personal Hotspot, because
/// cellular interfaces are point-to-point and don't deliver back to the device.
enum LockdownTransport {
	static let lockdownPort: UInt16 = 62078

	struct Route: Equatable {
		let destination: String
		var source: String?
		var usesLoopbackInterface = true
	}

	/// Returns the first route on which lockdownd answers.
	static func findRoute(port: UInt16 = lockdownPort) -> Route? {
		candidateRoutes().first { answersQueryType(on: $0, port: port) }
	}

	static func candidateRoutes() -> [Route] {
		let direct = localAddresses().prefix(3).flatMap { address in
			[Route(destination: address), Route(destination: "0.0.0.0", source: address)]
		}
		// Older iOS versions may only be reachable through the loopback VPN.
		return direct + [Route(destination: HeartbeatManager.shared.ipAddress, usesLoopbackInterface: false)]
	}

	/// Opens a blocking TCP socket. The caller owns the returned descriptor.
	static func connect(to port: UInt16, via route: Route, timeout: TimeInterval) throws -> Int32 {
		let fd = Darwin.socket(AF_INET6, SOCK_STREAM, 0)
		guard fd >= 0 else { throw posixError() }
		do {
			try configureAndConnect(fd, port: port, route: route, timeout: timeout)
			return fd
		} catch {
			Darwin.close(fd)
			throw error
		}
	}

	private static func configureAndConnect(_ fd: Int32, port: UInt16, route: Route, timeout: TimeInterval) throws {
		try setOption(fd, SOL_SOCKET, SO_NOSIGPIPE, Int32(1))
		try setOption(fd, IPPROTO_IPV6, IPV6_V6ONLY, Int32(0))
		if route.usesLoopbackInterface {
			let index = if_nametoindex("lo0")
			guard index != 0 else { throw posixError() }
			try setOption(fd, IPPROTO_IPV6, IPV6_BOUND_IF, index)
		}
		if let source = route.source {
			guard try withMappedAddress(source, port: 0, { Darwin.bind(fd, $0, $1) }) == 0 else { throw posixError() }
		}

		let flags = fcntl(fd, F_GETFL, 0)
		guard flags >= 0, fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0 else { throw posixError() }
		if try withMappedAddress(route.destination, port: port, { Darwin.connect(fd, $0, $1) }) != 0 {
			guard errno == EINPROGRESS else { throw posixError() }
			var descriptor = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
			let result = poll(&descriptor, 1, Int32(timeout * 1000))
			guard result != 0 else { throw POSIXError(.ETIMEDOUT) }
			guard result > 0 else { throw posixError() }
			var socketError: Int32 = 0
			var length = socklen_t(MemoryLayout<Int32>.size)
			guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &socketError, &length) == 0 else { throw posixError() }
			guard socketError == 0 else { throw posixError(socketError) }
		}
		guard fcntl(fd, F_SETFL, flags) == 0 else { throw posixError() }
	}

	/// `QueryType` needs no pairing, so it shows whether lockdownd accepts this route.
	private static func answersQueryType(on route: Route, port: UInt16) -> Bool {
		guard let fd = try? connect(to: port, via: route, timeout: 0.6) else { return false }
		defer { Darwin.close(fd) }

		let timeout = timeval(tv_sec: 0, tv_usec: 900_000)
		guard (try? setOption(fd, SOL_SOCKET, SO_RCVTIMEO, timeout)) != nil,
			  (try? setOption(fd, SOL_SOCKET, SO_SNDTIMEO, timeout)) != nil,
			  let body = try? PropertyListSerialization.data(
				fromPropertyList: ["Label": "Feather", "Request": "QueryType"], format: .xml, options: 0
			  ) else { return false }

		let request = withUnsafeBytes(of: UInt32(body.count).bigEndian) { Data($0) } + body
		guard request.withUnsafeBytes({ Darwin.send(fd, $0.baseAddress, $0.count, 0) }) == request.count,
			  let header = receive(4, from: fd) else { return false }
		let length = header.reduce(0) { $0 << 8 | Int($1) }
		guard (1...65_536).contains(length), let data = receive(length, from: fd),
			  let response = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
			return false
		}
		return response["Type"] as? String == "com.apple.mobile.lockdown"
	}

	private static func receive(_ count: Int, from fd: Int32) -> Data? {
		var data = Data(count: count)
		let received = data.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, count, MSG_WAITALL) }
		return received == count ? data : nil
	}

	/// IPv4 addresses that are delivered locally, with Wi-Fi first and Personal Hotspot second.
	private static func localAddresses() -> [String] {
		var first: UnsafeMutablePointer<ifaddrs>?
		guard getifaddrs(&first) == 0 else { return [] }
		defer { freeifaddrs(first) }

		var addresses: [(rank: Int, address: String)] = []
		for interface in sequence(first: first, next: { $0?.pointee.ifa_next }).compactMap({ $0?.pointee }) {
			let flags = Int32(bitPattern: interface.ifa_flags)
			guard flags & (IFF_UP | IFF_RUNNING) == IFF_UP | IFF_RUNNING,
				  flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
				  let address = interface.ifa_addr, address.pointee.sa_family == sa_family_t(AF_INET) else { continue }
			var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
			guard getnameinfo(address, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count),
							  nil, 0, NI_NUMERICHOST) == 0 else { continue }
			let name = String(cString: interface.ifa_name)
			addresses.append((name == "en0" ? 0 : name.hasPrefix("bridge") ? 1 : 2, String(cString: host)))
		}
		return addresses.sorted { $0.rank < $1.rank }.map(\.address)
	}

	private static func withMappedAddress(
		_ ipv4: String, port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> Int32
	) throws -> Int32 {
		var address = sockaddr_in6()
		address.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
		address.sin6_family = sa_family_t(AF_INET6)
		address.sin6_port = port.bigEndian
		guard inet_pton(AF_INET6, "::ffff:\(ipv4)", &address.sin6_addr) == 1 else { throw POSIXError(.EINVAL) }
		return withUnsafePointer(to: &address) {
			$0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
				body($0, socklen_t(MemoryLayout<sockaddr_in6>.size))
			}
		}
	}

	private static func setOption<T>(_ fd: Int32, _ level: Int32, _ name: Int32, _ value: T) throws {
		let result = withUnsafePointer(to: value) {
			setsockopt(fd, level, name, $0, socklen_t(MemoryLayout<T>.size))
		}
		guard result == 0 else { throw posixError() }
	}

	private static func posixError(_ code: Int32 = errno) -> POSIXError {
		POSIXError(POSIXErrorCode(rawValue: code) ?? .EIO)
	}
}
