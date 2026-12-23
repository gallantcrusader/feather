//
//  LockdownConnection.swift
//  Feather
//

import Darwin
import Foundation
import IDevice

struct LockdownError: LocalizedError, CustomStringConvertible {
	let description: String
	
	var errorDescription: String? { description }
	
	static func check(_ error: UnsafeMutablePointer<IdeviceFfiError>?, _ context: String) throws {
		guard let error else { return }
		defer { idevice_error_free(error) }
		let detail = error.pointee.message.map { String(cString: $0) } ?? "Unknown error"
		throw LockdownError(description: "\(context): \(detail) (\(error.pointee.code))")
	}
}

/// Starts services on this device through lockdownd, using a lockdown pairing record.
final class LockdownConnection {
	private let _route: LockdownTransport.Route
	private var _record: OpaquePointer?
	
	/// Whether the file is a lockdown record, as opposed to a Remote Pairing file.
	static func isLockdownRecord(_ data: Data) -> Bool {
		guard let record = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] else {
			return false
		}
		return record["HostID"] is String && record["HostPrivateKey"] is Data
	}
	
	init(record: Data) throws {
		guard let route = LockdownTransport.findRoute() else {
			throw LockdownError(description: .localized("Could not reach this device. Connect to Wi-Fi or turn on Personal Hotspot, then try again."))
		}
		_route = route
		try LockdownError.check(record.withUnsafeBytes {
			idevice_pairing_file_from_bytes($0.bindMemory(to: UInt8.self).baseAddress, UInt(record.count), &_record)
		}, "Failed to read the pairing file")
	}
	
	deinit { idevice_pairing_file_free(_record) }
	
	/// Connects to a service. `makeClient` receives the connection and takes ownership of it.
	func start(
		_ service: String,
		makeClient: (OpaquePointer?, UnsafeMutablePointer<OpaquePointer?>) -> UnsafeMutablePointer<IdeviceFfiError>?
	) throws -> (client: OpaquePointer, socket: LockdownSocket) {
		let (port, usesTLS) = try _requestPort(for: service)
		
		let socket = try LockdownSocket(port: port, route: _route)
		socket.setTimeout(15)
		let device = try socket.makeDevice()
		if usesTLS, let error = idevice_start_session(device, _record, false) {
			idevice_free(device)
			try LockdownError.check(error, "Failed to secure \(service)")
		}
		
		var client: OpaquePointer?
		try LockdownError.check(makeClient(device, &client), "Failed to open \(service)")
		guard let client else { throw LockdownError(description: "Failed to open \(service)") }
		socket.setTimeout(nil)
		return (client, socket)
	}
	
	private func _requestPort(for service: String) throws -> (port: UInt16, usesTLS: Bool) {
		let socket = try LockdownSocket(port: LockdownTransport.lockdownPort, route: _route)
		defer { socket.close() }
		socket.setTimeout(15)
		
		var lockdown: OpaquePointer?
		try LockdownError.check(lockdownd_new(socket.makeDevice(), &lockdown), "Failed to open lockdownd")
		defer { lockdownd_client_free(lockdown) }
		try LockdownError.check(lockdownd_start_session(lockdown, _record), "Failed to start a lockdown session")
		
		var port: UInt16 = 0
		var usesTLS = false
		try LockdownError.check(lockdownd_start_service(lockdown, service, &port, &usesTLS), "Failed to start \(service)")
		return (port, usesTLS)
	}
}

/// A device socket that can be shut down from another thread, which unblocks any library call waiting on it.
final class LockdownSocket {
	private let _fd: Int32
	private let _lock = NSLock()
	private var _isClosed = false
	private var _timeout: DispatchWorkItem?
	
	init(port: UInt16, route: LockdownTransport.Route) throws {
		do {
			_fd = try LockdownTransport.connect(to: port, via: route, timeout: 3)
		} catch {
			throw LockdownError(description: "Failed to connect to device port \(port): \(error.localizedDescription)")
		}
	}
	
	deinit { close() }
	
	/// The library duplicates the descriptor, so this object still closes its own.
	func makeDevice() throws -> OpaquePointer? {
		var device: OpaquePointer?
		try LockdownError.check(idevice_from_fd(_fd, "Feather", &device), "Failed to open the device connection")
		return device
	}
	
	/// Replaces any earlier timeout. Pass nil to wait indefinitely.
	func setTimeout(_ seconds: TimeInterval?) {
		_lock.lock()
		defer { _lock.unlock() }
		_timeout?.cancel()
		_timeout = nil
		guard let seconds, !_isClosed else { return }
		let work = DispatchWorkItem { [weak self] in self?.shutdown() }
		_timeout = work
		DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + seconds, execute: work)
	}
	
	func shutdown() {
		_lock.lock()
		defer { _lock.unlock() }
		if !_isClosed { Darwin.shutdown(_fd, SHUT_RDWR) }
	}
	
	func close() {
		_lock.lock()
		defer { _lock.unlock() }
		guard !_isClosed else { return }
		_isClosed = true
		_timeout?.cancel()
		Darwin.close(_fd)
	}
}
