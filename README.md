# Log Masker

A small offline browser tool for reviewing security logs before sharing them.

Open **index.html** directly in your browser. Paste a synthetic event and select **Mask log**.
The same IPv4 address or email gets the same label within a run.

```text
from=192.0.2.7 to=ops@example.org
from=[IP_001] to=[EMAIL_001]
```

Check the output manually. Rules can miss sensitive data. Use synthetic examples for testing.
Keep real logs outside the repository. Run the tests with Node.js 22+ using `node --test`.
