// Basic widget test for the example app.

import 'package:flutter_test/flutter_test.dart';

import 'package:flutter_app_integrity_example/main.dart';

void main() {
  testWidgets('renders the demo actions', (WidgetTester tester) async {
    await tester.pumpWidget(const DemoApp());
    expect(find.text('1 · Ensure key + enroll'), findsOneWidget);
    expect(find.text('2 · Sign sample request'), findsOneWidget);
  });
}
