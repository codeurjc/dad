-- proporcion — las transparencias van en 16:9.
--
-- La extension fija 1280x720. Un mazo puede cambiar el tamano en su cabecera
-- (por ejemplo, 1920x1080), pero no la proporcion: si `width` y `height` no
-- dan 16:9, el render falla y dice por que.

local function number(value)
  if value == nil then return nil end
  return tonumber(pandoc.utils.stringify(value))
end

function Meta(meta)
  local width, height = number(meta.width), number(meta.height)
  if width == nil or height == nil or height == 0 then return nil end
  if math.abs(width / height - 16 / 9) > 0.01 then
    local message = string.format(
      "codeurjc: las transparencias tienen que ser 16:9 y este mazo pide %gx%g. "
        .. "Quita `width` y `height` de la cabecera (la plantilla pone 1280x720) "
        .. "o usa un tamano 16:9, como 1920x1080.",
      width, height)
    -- `error` no basta: Quarto lo registra y sigue. Hay que salir.
    if quarto and quarto.log and quarto.log.error then
      quarto.log.error(message)
    else
      io.stderr:write("[ERROR] ", message, "\n")
    end
    os.exit(1)
  end
  return nil
end
