// LOCAL QR CODE DECODER (Module 5)
//
// Decodes QR codes entirely on the user's device using jsQR.
// It accepts an image File, draws it onto a temporary canvas to extract pixel
// data, then feeds those pixels to jsQR for decoding. Returns the decoded
// payload as a plain string. It NEVER opens, fetches, resolves, or executes
// the decoded content. No network requests. No external services. No DOM
// side-effects beyond a short-lived offscreen canvas.

import jsQR from 'jsqr'

/**
 * Loads an image File into an HTMLImageElement via a temporary object URL.
 * @param {File} file
 * @returns {Promise<HTMLImageElement>}
 */
function loadImage(file) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file)
    const img = new Image()
    img.onload = () => { URL.revokeObjectURL(url); resolve(img) }
    img.onerror = () => { URL.revokeObjectURL(url); reject(new Error('The selected file could not be loaded as an image.')) }
    img.src = url
  })
}

/**
 * Draws an image onto a temporary canvas and returns its RGBA pixel data.
 * @param {HTMLImageElement} img
 * @returns {{ data: Uint8ClampedArray, width: number, height: number }}
 */
function getImageData(img) {
  const canvas = document.createElement('canvas')
  canvas.width = img.naturalWidth
  canvas.height = img.naturalHeight
  const ctx = canvas.getContext('2d')
  ctx.drawImage(img, 0, 0)
  return ctx.getImageData(0, 0, canvas.width, canvas.height)
}

/**
 * Decodes a QR code from raw RGBA pixels. Pure and synchronous: no DOM, no network.
 * This is the part of decoding that does not need a browser, so it can be tested in Node.
 *
 * @param {Uint8ClampedArray} data  RGBA pixel data (length = width * height * 4)
 * @param {number} width
 * @param {number} height
 * @returns {{ payload: string } | { error: string }}
 */
export function decodeQRFromPixels(data, width, height) {
  let result
  try {
    result = jsQR(data, width, height)
  } catch {
    return { error: 'An unexpected error occurred while trying to decode the QR code.' }
  }

  if (!result) {
    return { error: 'No QR code was detected in this image. Make sure the image contains a clear, complete QR code.' }
  }

  return { payload: result.data }
}

/**
 * Decodes a QR code from an image file entirely on the user's device.
 *
 * Returns `{ payload }` on success or `{ error }` on failure.
 * The payload is treated as untrusted text. It is never opened, fetched,
 * resolved, or executed.
 *
 * @param {File} file  An image file selected by the user (PNG, JPEG, WebP, etc.)
 * @returns {Promise<{ payload: string } | { error: string }>}
 */
export async function decodeQRImage(file) {
  if (!file) return { error: 'No file was provided.' }
  if (!(file instanceof File)) return { error: 'The provided value is not a valid file.' }
  // Some browsers report an empty type for valid images; those fall through to the load check below.
  if (file.type && !file.type.startsWith('image/')) return { error: `Unsupported file type: "${file.type}". Please select an image file (PNG, JPEG, or WebP).` }

  let img
  try {
    img = await loadImage(file)
  } catch {
    return { error: 'The selected file could not be loaded as an image. It may be corrupted or in an unsupported format.' }
  }

  if (img.naturalWidth === 0 || img.naturalHeight === 0) {
    return { error: 'The image has no visible content (zero dimensions).' }
  }

  let imageData
  try {
    imageData = getImageData(img)
  } catch {
    return { error: 'Failed to read pixel data from the image.' }
  }

  return decodeQRFromPixels(imageData.data, imageData.width, imageData.height)
}
