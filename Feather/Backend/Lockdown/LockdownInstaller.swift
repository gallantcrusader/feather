//
//  LockdownInstaller.swift
//  Feather
//

import Foundation
import IDevice
import IDeviceSwift
import OSLog
import UIKit.UIApplication

/// Installs an IPA through this device's own lockdownd. Unlike `InstallationProxy` on iOS 17.4+, this
/// takes a lockdown pairing record and doesn't need a VPN.
final class LockdownInstaller {
	private let _viewModel: InstallerStatusViewModel
	
	init(viewModel: InstallerStatusViewModel) {
		_viewModel = viewModel
	}
	
	/// The stored pairing file, if it's one this installer should handle.
	static func storedRecord() -> Data? {
		// Older versions already use lockdown records through `InstallationProxy`.
		guard
			#available(iOS 17.4, *),
			let data = FileManager.default.contents(atPath: HeartbeatManager.pairingFile()),
			LockdownConnection.isLockdownRecord(data)
		else {
			return nil
		}
		return data
	}
	
	func install(at url: URL, record: Data, suspend: Bool) async throws {
		try await Task.detached(priority: .utility) { [self] in
			let connection = try LockdownConnection(record: record)
			// lockdownd drops network clients that don't answer its heartbeat.
			let heartbeat = try LockdownHeartbeat(connection: connection)
			defer { heartbeat.stop() }
			
			await _setStatus(.sendingPayload)
			let remotePath = try await _upload(url, connection: connection)
			
			await _setStatus(.installing)
			try await _install(remotePath, connection: connection, suspend: suspend)
			
			try await Task.sleep(nanoseconds: 350_000_000)
			await _setStatus(.completed(.success(())))
		}.value
	}
	
	private func _upload(_ url: URL, connection: LockdownConnection) async throws -> String {
		let file = try FileHandle(forReadingFrom: url)
		defer { try? file.close() }
		let totalSize = try file.seekToEnd()
		try file.seek(toOffset: 0)
		
		let (client, socket) = try connection.start("com.apple.afc") { afc_client_new($0, $1) }
		defer {
			afc_client_free(client)
			socket.close()
		}
		
		let directory = "PublicStaging"
		let remotePath = "/\(directory)/\(UUID().uuidString).ipa"
		socket.setTimeout(30)
		try LockdownError.check(afc_make_directory(client, directory), "Failed to prepare the upload")
		
		var remoteFile: OpaquePointer?
		try LockdownError.check(afc_file_open(client, remotePath, AfcWrOnly, &remoteFile), "Failed to create the upload")
		do {
			var written: UInt64 = 0
			while let chunk = try file.read(upToCount: 4 * 1024 * 1024), !chunk.isEmpty {
				socket.setTimeout(30)
				try LockdownError.check(chunk.withUnsafeBytes {
					afc_file_write(remoteFile, $0.bindMemory(to: UInt8.self).baseAddress, chunk.count)
				}, "Failed to upload the app")
				written += UInt64(chunk.count)
				let progress = Double(written) / Double(totalSize)
				await MainActor.run { _viewModel.uploadProgress = progress }
			}
		} catch {
			idevice_error_free(afc_file_close(remoteFile))
			idevice_error_free(afc_remove_path(client, remotePath))
			throw error
		}
		try LockdownError.check(afc_file_close(remoteFile), "Failed to finish the upload")
		return remotePath
	}
	
	private func _install(_ remotePath: String, connection: LockdownConnection, suspend: Bool) async throws {
		let (client, socket) = try connection.start("com.apple.mobile.installation_proxy") { installation_proxy_new($0, $1) }
		defer {
			installation_proxy_client_free(client)
			socket.close()
		}
		
		if suspend {
			// Feather can't be replaced while it's in the foreground.
			await MainActor.run {
				_ = UIApplication.shared.perform(#selector(NSXPCConnection.suspend))
			}
		}
		
		// The callback only runs during this call, so the view model outlives it.
		let context = Unmanaged.passUnretained(_viewModel).toOpaque()
		try LockdownError.check(installation_proxy_install_with_callback(client, remotePath, nil, { progress, context in
			guard let context else { return }
			let viewModel = Unmanaged<InstallerStatusViewModel>.fromOpaque(context).takeUnretainedValue()
			DispatchQueue.main.async { viewModel.installProgress = Double(progress) / 100 }
		}, context), "Failed to install the app")
	}
	
	@MainActor
	private func _setStatus(_ status: InstallerStatusViewModel.InstallerStatus) {
		_viewModel.status = status
	}
}

/// Answers lockdownd's heartbeat on its own thread until stopped.
private final class LockdownHeartbeat {
	private let _socket: LockdownSocket
	
	init(connection: LockdownConnection) throws {
		let (client, socket) = try connection.start("com.apple.mobile.heartbeat") { heartbeat_new($0, $1) }
		_socket = socket
		
		let thread = Thread {
			var interval: UInt64 = 15
			while true {
				var next: UInt64 = 0
				if let error = heartbeat_get_marco(client, interval, &next) ?? heartbeat_send_polo(client) {
					Logger.misc.info("Lockdown heartbeat ended: \(error.pointee.message.map { String(cString: $0) } ?? "")")
					idevice_error_free(error)
					break
				}
				interval = next + 5
			}
			heartbeat_client_free(client)
			socket.close()
		}
		thread.name = "lockdown-heartbeat"
		thread.start()
	}
	
	/// Ends the pending read, which makes the thread clean up and exit.
	func stop() {
		_socket.shutdown()
	}
}
