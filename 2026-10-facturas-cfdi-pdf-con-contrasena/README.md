# Facturas CFDI falsas en PDF con contraseña: así esconden el enlace a los filtros de correo (México, oct-2026)

*Christopher Leon · 2026-12-03 · TLP:CLEAR · en español*

## Resumen

- **Señuelo:** correos «Notificacion - XXXXXX» con una «factura» en PDF protegida con contraseña. La contraseña viene escrita en el mismo correo («código de acceso: 3127»).
- **Truco:** el PDF está **cifrado con AES-128**. Sin la contraseña, los filtros de correo no pueden leer el enlace que trae adentro. Para una persona basta con copiar el código del correo.
- **Contenido:** una sola página que imita un aviso de CFDI («Su documento está listo… descargue PDF y XML») y un botón con un enlace a un VPS de GoDaddy. El enlace lleva **el correo de la víctima codificado en base64** para rastrear quién dio clic.
- **Antianálisis:** la tabla interna del PDF (xref) está rota a propósito y librerías comunes como `pypdf` fallan al abrirlo.
- **Detección:** una regla YARA propia detectó **2 de 2** señuelos y **0 de 36** PDFs legítimos en 120 días de buzón real. Además, el sistema automático prueba las contraseñas que vienen en el cuerpo del correo y extrae el enlace sin visitarlo.

## 1. Los correos

| Fecha (UTC) | Remitente | Asunto | Adjunto |
|---|---|---|---|
| 2026-10-12 17:19 | `f…l@bvconline[.]com[.]ar` | Notificacion - YQIA54 | `V3N2-Q3E3.pdf` (4,169 B) |
| 2026-10-14 15:45 | `g…c@live[.]com[.]mx` | Notificacion - FUKKRFO | `X2-I5.pdf` (4,169 B) |

- Las direcciones van recortadas porque son cuentas de terceros, probablemente robadas.
- Los dos pasan **DKIM y DMARC**: salen de cuentas reales, probablemente robadas, de un ISP argentino y de Hotmail México. Por eso el filtro de spam no los frena.
- El cuerpo es el mismo, salvo códigos aleatorios que cambian en cada envío para que el correo no se vea idéntico:
  > «Adjuntamos la factura correspondiente al número 772192 para su consulta. Para abrir el archivo adjunto, utilice el siguiente código de acceso: 3127».
- El asunto lleva un sufijo aleatorio de 6–7 caracteres y el nombre del PDF también es aleatorio (`X2-I5.pdf`, `V3N2-Q3E3.pdf`).

## 2. El PDF

- 1 página A4, fuentes Helvetica, **una sola anotación de enlace** (`/Subtype /Link`) colocada como botón.
- Cifrado estándar de PDF: `/Filter /Standard /V 4 /R 4 /CFM /AESV2` (AES-128). La contraseña de usuario es el código del correo: **3127** y **1441**.
- La tabla `xref` apunta todos los objetos al desplazamiento 0. Los lectores tolerantes, como Acrobat o el navegador, lo reparan; algunos analizadores automáticos no.
- Texto visible, ya descifrado:
  > «Su documento está listo · FACTURA: 772192 · IMPORTE: ******** · FECHA DE EMISIÓN: 13/10/2026 · …generado correctamente en los formatos PDF y XML. Para descargar los archivos, haga clic en el botón…»

### Cómo se descifró sin abrirlo

Se siguió la especificación del cifrado estándar de PDF (ISO 32000, algoritmo 2):

1. Por cada contraseña candidata (todas las palabras del cuerpo del correo), se deriva la llave: `MD5(contraseña‖relleno + /O + /P + /ID)` repetido 50 veces.
2. Se valida contra el campo `/U` del PDF. La llave correcta reproduce `/U`.
3. Cada texto cifrado se descifra con AES-CBC usando la llave del objeto: `MD5(llave + n.º de objeto + generación + "sAlT")`.

Así se obtiene el enlace del botón **sin ejecutar el PDF ni visitar la URL**.

## 3. Infraestructura

| Enlace (sin el correo de la víctima) | Observación |
|---|---|
| `hxxps://130[.]33[.]109[.]208[.]host[.]secureserver[.]net/<base64 del correo>` | Nombre por defecto de un VPS de GoDaddy. La IP invertida sería 208.109.33.130 (inferida del nombre, no resuelta) |
| `hxxps://58[.]176[.]169[.]192[.]host[.]secureserver[.]net/<base64 del correo>` | Ídem, 192.169.176.58 (inferida) |

- La ruta del enlace es el correo de la víctima en base64. Sirve para validar el clic y, probablemente, para mostrar una página «personalizada».
- **No se visitaron los enlaces.** La carga final, que podría ser un troyano bancario o el robo de credenciales, queda sin confirmar.

## 4. Por qué funciona en México

- **CFDI:** en México toda factura llega como PDF + XML, así que «descargue su PDF y XML» suena completamente normal.
- **Cifrado del PDF:** deja ciego al filtro de correo, mientras que una persona solo tiene que copiar el código.
- **Cuentas reales:** los correos salen de cuentas reales con DKIM y DMARC válidos, así que la reputación del remitente no ayuda.

## Detección

- **YARA:** [`PDF_Encrypted_Invoice_Lure_Hidden_Link.yar`](../detections/yara/PDF_Encrypted_Invoice_Lure_Hidden_Link.yar). Busca un PDF de menos de 12 KB con cifrado estándar AES, una página y una sola anotación de enlace. Resultado: 2/2 señuelos y 0/36 PDFs legítimos (facturas, CFDI y fichas de proveedores) en 120 días de buzón.
- **Regla de comportamiento para filtros de correo:** PDF cifrado + contraseña escrita en el cuerpo + enlace oculto = malicioso.

## IOCs

```
sha256 9b1ed70f0faa8d095645b61f0c636e1ea9fc334495f97f0056f416514baa4d81  V3N2-Q3E3.pdf
sha256 e7f09360e3c4784b014f057618ca8b2dee163a9555f6926d199bbf147d7cf1b1  X2-I5.pdf
md5    422ff5399e81283d12268fa1d543aecb  V3N2-Q3E3.pdf
md5    0747b4f321122575b41bc9c5c118dacb  X2-I5.pdf
host   130.33.109.208.host.secureserver[.]net
host   58.176.169.192.host.secureserver[.]net
email  f…l@bvconline[.]com[.]ar (probablemente comprometida)
email  g…c@live[.]com[.]mx (probablemente comprometida)
asunto «Notificacion - [A-Z0-9]{6,7}»
```

## MITRE ATT&CK

T1566.001 Spearphishing Attachment · T1027.013 Encrypted/Encoded File · T1204.001 User Execution: Malicious Link · T1036 Masquerading

## Recomendaciones para PyMEs

1. Ningún proveedor serio manda facturas CFDI con contraseña en el mismo correo. **Trátalo como alerta roja.**
2. Las facturas legítimas se pueden verificar en el portal del SAT con el folio fiscal (UUID).
3. Si tu filtro de correo lo permite, pon en cuarentena los PDF cifrados que lleguen de remitentes nuevos.
