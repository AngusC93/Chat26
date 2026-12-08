# An OMEMO reference client for interop tests (make omemo-interop): Syndace's
# python-omemo with the OMEMO 0.3 backend, through slixmpp-omemo. Test only:
# oldmemo and slixmpp-omemo are AGPL-3.0, and nothing here ships with Chat26.
FROM python:3.12-slim
RUN pip install --no-cache-dir 'slixmpp==1.17.0' 'slixmpp-omemo==2.2.0' 'oldmemo[xml]==2.1.0' 'omemo==2.1.0'
COPY bot.py /bot.py
ENTRYPOINT ["python", "-u", "/bot.py"]
