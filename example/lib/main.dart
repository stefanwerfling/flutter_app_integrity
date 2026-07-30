import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:flutter_app_integrity/flutter_app_integrity.dart';

void main() => runApp(const DemoApp());

class DemoApp extends StatefulWidget {
  const DemoApp({super.key});
  @override
  State<DemoApp> createState() => _DemoAppState();
}

class _DemoAppState extends State<DemoApp> {
  String _clientId = 'demo-client';
  String _publicKey = '';
  String _output = '';
  String _error = '';

  Future<void> _run(Future<void> Function() action) async {
    setState(() => _error = '');
    try {
      await action();
    } catch (e) {
      setState(() => _error = '$e');
    }
  }

  Future<void> _enroll() => _run(() async {
        await AppIntegrity.ensureDeviceKey();
        final pem = await AppIntegrity.devicePublicKeyPem();
        final binding = await AppIntegrity.bindingString();
        setState(() {
          _publicKey = pem;
          _output = 'binding: $binding';
        });
      });

  Future<void> _signSample() => _run(() async {
        final body = utf8.encode(jsonEncode({'amount': 42, 'currency': 'EUR'}));
        final signed = await AppIntegrity.sign(
          method: 'POST',
          path: '/v1/order',
          body: body,
          clientId: _clientId,
        );
        setState(() => _output =
            const JsonEncoder.withIndent('  ').convert(signed.toHeaders()));
      });

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      home: Scaffold(
        appBar: AppBar(title: const Text('flutter_app_integrity')),
        body: SingleChildScrollView(
          padding: const EdgeInsets.all(16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              TextField(
                decoration: const InputDecoration(labelText: 'clientId'),
                controller: TextEditingController(text: _clientId),
                onChanged: (v) => _clientId = v,
              ),
              const SizedBox(height: 12),
              FilledButton(
                onPressed: _enroll,
                child: const Text('1 · Ensure key + enroll'),
              ),
              const SizedBox(height: 8),
              FilledButton(
                onPressed: _signSample,
                child: const Text('2 · Sign sample request'),
              ),
              if (_error.isNotEmpty) ...[
                const SizedBox(height: 12),
                Text(_error, style: const TextStyle(color: Colors.red)),
              ],
              if (_publicKey.isNotEmpty) ...[
                const SizedBox(height: 16),
                const Text('Device public key (PEM):'),
                SelectableText(_publicKey,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 11)),
              ],
              if (_output.isNotEmpty) ...[
                const SizedBox(height: 16),
                const Text('Output:'),
                SelectableText(_output,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 12)),
              ],
            ],
          ),
        ),
      ),
    );
  }
}
