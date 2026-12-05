import { defineConfig, globalIgnores } from 'eslint/config'
import nextVitals from 'eslint-config-next/core-web-vitals'
import nextTs from 'eslint-config-next/typescript'

const unusedVarsOptions = {
	vars: 'all',
	args: 'all',
	caughtErrors: 'all',
	argsIgnorePattern: '^_$'
}

const eslintConfig = defineConfig([
	...nextVitals,
	...nextTs,
	{
		linterOptions: { reportUnusedDisableDirectives: 'error' },
		rules: {
			'no-unused-vars': ['error', unusedVarsOptions],
			'no-useless-catch': 'error',
			'no-useless-constructor': 'error',
			'no-unneeded-ternary': 'error',
			'no-nested-ternary': 'error',
			'no-else-return': 'error',
			'no-lonely-if': 'error',
			complexity: ['error', 12],
			'max-depth': ['error', 4]
		}
	},
	{
		files: ['**/*.{ts,tsx,mts,cts}'],
		languageOptions: {
			parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname }
		},
		rules: {
			'no-unused-vars': 'off',
			'@typescript-eslint/no-unused-vars': ['error', unusedVarsOptions],
			'no-useless-constructor': 'off',
			'@typescript-eslint/no-useless-constructor': 'error',
			'@typescript-eslint/no-unnecessary-type-assertion': 'error'
		}
	},
	// Override default ignores of eslint-config-next.
	globalIgnores([
		// Default ignores of eslint-config-next:
		'.next/**',
		'out/**',
		'build/**',
		'next-env.d.ts'
	])
])

export default eslintConfig
