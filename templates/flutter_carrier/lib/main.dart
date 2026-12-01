import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

const MethodChannel loaderChannel = MethodChannel('thetustrat/loader');

void main() => runApp(const CarrierApp());

class CarrierApp extends StatelessWidget {
  const CarrierApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: '{{ project_name }}',
      home: Scaffold(
        appBar: AppBar(title: const Text('{{ project_name }}')),
        body: Center(
          child: Column(
            mainAxisAlignment: MainAxisAlignment.center,
            children: <Widget>[
              const Text('carrier ready'),
              const SizedBox(height: 16),
              FilledButton(
                onPressed: () => probeLoader(context),
                child: const Text('check loader'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

Future<void> probeLoader(BuildContext context) async {
  String status;
  try {
    status = await loaderChannel.invokeMethod<String>('status') ?? 'ok';
  } on MissingPluginException {
    status = 'loader not implemented';
  } on PlatformException catch (e) {
    status = e.message ?? 'loader error';
  }
  if (!context.mounted) {
    return;
  }
  ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(status)));
}
