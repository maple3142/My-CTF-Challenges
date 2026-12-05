import type { DetailedHTMLProps, HTMLAttributes } from 'react'
import type { Button } from '@spectrum-web-components/button'
import type { Textfield } from '@spectrum-web-components/textfield'
import type { StatusLight } from '@spectrum-web-components/status-light'

type ElementProps<T extends HTMLElement> = DetailedHTMLProps<HTMLAttributes<T>, T>

declare module 'react' {
	namespace JSX {
		interface IntrinsicElements {
			'sp-theme': ElementProps<HTMLElement> & { system?: string; color?: string; scale?: string }
			'sp-status-light': ElementProps<StatusLight> & { variant?: StatusLight['variant'] }
			'sp-card': ElementProps<HTMLElement> & { heading?: string; subheading?: string }
			'sp-button': ElementProps<Button> & {
				variant?: 'accent' | 'primary' | 'secondary' | 'negative'
				treatment?: 'fill' | 'outline'
				type?: 'button' | 'submit' | 'reset'
				disabled?: boolean
				href?: string
			}
			'sp-textfield': ElementProps<Textfield> & {
				readonly?: boolean
				multiline?: boolean
				rows?: number
				label?: string
				name?: string
				type?: 'url' | 'text' | 'password'
				value?: string
				required?: boolean
				placeholder?: string
				autocomplete?: string
			}
			'sp-field-label': ElementProps<HTMLElement> & { for?: string }
			'sp-help-text': ElementProps<HTMLElement> & { variant?: 'neutral' | 'negative' }
			'sp-link': ElementProps<HTMLElement> & {
				href?: string
				target?: string
				rel?: string
				variant?: 'secondary'
				quiet?: boolean
			}
			'sp-tag': ElementProps<HTMLElement> & { size?: 's' | 'm' | 'l' }
			'sp-button-group': ElementProps<HTMLElement> & { vertical?: boolean }
			'sp-progress-circle': ElementProps<HTMLElement> & { label?: string }
			'sp-divider': ElementProps<HTMLElement> & { size?: 's' | 'm' | 'l' }
			'sp-illustrated-message': ElementProps<HTMLElement>
		}
	}
}
