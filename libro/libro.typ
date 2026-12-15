// Libro de la asignatura para el deposito en BURJC Digital (Anexo III.1).
// Se compila con: python tools/construir_libro.py
// Los huecos marcados con #pendiente hay que rellenarlos antes del deposito.

#let autores = (
  "Micael Gallego",
  "Francisco Gortázar",
  "Michel Maes",
  "Óscar Soto",
  "Iván Chicano",
)
#let asignatura = "Desarrollo de Aplicaciones Distribuidas"
#let grado = "Grado en Ingeniería de Computadores (ETSII)"
#let fecha = "2026"
#let url-licencia = "https://creativecommons.org/licenses/by-sa/4.0/deed.es"
#let mazos = json("mazos.json")
#let externos = json("externos.json")

#set document(
  title: "Materiales de la asignatura " + asignatura,
  author: autores,
  description: "Material docente en abierto de la Universidad Rey Juan Carlos. Licencia CC BY-SA 4.0: " + url-licencia,
  keywords: ("CC BY-SA 4.0", "acceso abierto", "URJC", asignatura),
)
#set text(lang: "es", size: 11pt)
#set page(paper: "a4", margin: 2.2cm)
#set heading(numbering: "1.1")
#show heading.where(level: 1): it => { pagebreak(weak: true); it; v(0.6em) }
#show link: set text(fill: rgb("#1b6ca8"))

#let pendiente(cuerpo) = block(
  width: 100%, inset: 10pt, radius: 3pt,
  stroke: (paint: rgb("#cb0017"), dash: "dashed"), fill: rgb("#fff4f4"),
  [*PENDIENTE:* #cuerpo],
)

// Dos diapositivas por pagina
#let transparencias(tema) = {
  for mazo in mazos.filter(m => m.tema == tema) {
    for n in range(mazo.paginas) {
      block(breakable: false, below: 8pt, stroke: 0.5pt + gray,
        image(mazo.fichero, page: n + 1, width: 100%, height: 11.3cm, fit: "contain"))
    }
  }
}

// Portada. Comprobar contra el modelo oficial de la convocatoria.
#align(center)[
  #v(2cm)
  #text(24pt, weight: "bold")[Materiales de la asignatura \ #asignatura]
  #v(1cm)
  #text(14pt, autores.join(linebreak()))
  #v(1cm)
  #fecha
  #v(1.5cm)
  #text(14pt, weight: "bold")[Material docente en abierto de la Universidad Rey Juan Carlos]
  #v(0.5cm)
  Asignatura: #asignatura \
  #grado
  #v(0.5cm)
  Depositado en BURJC Digital: \
  #link("https://burjcdigital.urjc.es")
  #pendiente[sustituir por el _handle_ del depósito.]
  #v(1fr)
  #box(stroke: 1pt, inset: 6pt, radius: 3pt)[*CC BY-SA 4.0*]
  #pendiente[poner el icono oficial de la licencia.]
]
#pagebreak()

// Pagina de creditos
#v(1fr)
©2023–2026 #autores.join(", ")

Algunos derechos reservados. Esta obra se distribuye bajo la licencia
"Atribución-CompartirIgual 4.0 Internacional" de Creative Commons, disponible en
#link(url-licencia).

El código fuente de los programas se distribuye bajo licencia Apache-2.0.

#heading(level: 2, numbering: none)[Declaración sobre el uso de inteligencia artificial generativa]
#pendiente[declaración según el Anexo VI: tipo de herramientas, forma y grado de
uso por tema, y manifiesto de revisión y responsabilidad de los autores.]
#pagebreak()

#outline(title: "Índice", depth: 2)

= Guía de estudio
#pendiente[para cada sesión: materiales, contenidos, objetivos de aprendizaje,
actividades y trabajo personal recomendado.]

= Presentaciones o transparencias
#for tema in mazos.map(m => (m.tema, m.titulo)).dedup() {
  heading(level: 2, numbering: none, [Tema #tema.at(0). #tema.at(1)])
  transparencias(tema.at(0))
  pagebreak(weak: true)
}

= Colecciones de ejercicios y prácticas
Los enunciados que aparecen en las transparencias tienen su solución en el código
fuente:

#table(columns: (auto, 1fr), inset: 6pt,
  [*Tema*], [*Soluciones*],
  [1.1], [`fund-ejer1`],
  [1.3], [`ddd-ejer1`],
  [2.2], [`web_ejer1` a `web_ejer7`],
  [2.3], [`rest_ejer1`],
  [2.5], [`bd_ejer1`, `bd_ejer2`],
  [3.2], [`eventos-ejer1`],
  [4.2], [en las propias transparencias y `ejer4` a `ejer8`],
  [4.3], [`ejercicio-1`],
  [4.4], [`k8s-ejer1`],
  [5.5], [`balanceo-ejer1`],
  [5.8], [`obs-ejer1`],
)
#if externos.len() == 0 {
  pendiente[incorporar enunciados, soluciones y prácticas de los temas que faltan,
  e incluir aquí el texto completo de cada uno.]
} else {
  for grupo in externos.map(e => e.grupo).dedup() {
    heading(level: 2, grupo)
    for doc in externos.filter(e => e.grupo == grupo) {
      heading(level: 3, numbering: none, doc.titulo)
      for n in range(doc.paginas) {
        block(breakable: false, below: 8pt, stroke: 0.5pt + gray,
          image(doc.fichero, page: n + 1, width: 100%, height: 22cm, fit: "contain"))
      }
    }
  }
}

= Programas de ordenador
El código fuente se adjunta al depósito en `codigo-fuente.zip`. Cada carpeta
incluye un fichero README con sus instrucciones.
Repositorio público: #link("https://github.com/codeurjc/dad").

#table(columns: (auto, 1fr), inset: 6pt,
  [*Tema*], [*Contenido*],
  [1.1], [Relojes lógicos, quórums y consenso Raft],
  [1.3], [Domain-Driven Design],
  [2.2], [Aplicaciones web con Spring MVC],
  [2.3], [APIs REST y sus clientes],
  [2.5], [Bases de datos SQL con Spring Data],
  [2.6], [Construcción y despliegue],
  [3.1], [Mensajes con RabbitMQ],
  [3.2], [Arquitecturas dirigidas por eventos],
  [4.2 y 4.3], [Imágenes Docker y Docker Compose],
  [4.4], [Kubernetes],
  [5.1 a 5.8], [Escalabilidad, balanceo, cachés, pruebas de carga y observabilidad],
)
#pendiente[identificador SWHID del archivo en Software Heritage.]

= Materiales para el aula virtual
#pendiente[descripción de los ficheros de Moodle (`.mbz`) que se adjunten, temas
que cubren y, si es posible, su versión en PDF. Borrar este capítulo si no se
presentan.]
