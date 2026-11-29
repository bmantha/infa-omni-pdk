# Clinic demo front end

Zero-dependency Node app (>= 20) that shows the same SOQL query returned to different callers.
The server logs in to Keycloak as each persona, calls the Flex Gateway MCP route with the JWT, and the
page renders what `classification-dam-gate-policy` let through, next to the DAM protections applied.
See `../README.md` ("Live demo") for the gateway side.

```
GATEWAY_URL=https://<gateway>/hc/sobject-all/ \
KC_TOKEN_URL=https://<keycloak>/realms/clinic/protocol/openid-connect/token \
npm start            # http://localhost:3000
```

Optional: `KC_CLIENT` (clinic-app), `KC_PASSWORD` (demo1234, a dummy demo realm), `PERSONAS`, `QUERY`, `PORT`.
The "forged header" checkbox sends `x-dam-user-groups` as Gina to show the gateway ignoring it.

Heroku: `heroku create && heroku config:set GATEWAY_URL=... KC_TOKEN_URL=... && git subtree push --prefix <path>/demo-app heroku main`.
The password grant is for the dummy demo realm only; a real app would use the authorization-code flow.
